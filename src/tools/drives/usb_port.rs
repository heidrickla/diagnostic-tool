//! A USB source disk's hub port, proved from its devnode and the hub's connection reply.
//! Discovery only reads this PC. A cycle is available after the recovery engine has released
//! every source handle and supplied its destination disks.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::Path;
use std::ptr::{null, null_mut};

use serde_json::json;
use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Registry_PropertyW, CM_Get_Device_IDW, CM_Get_Parent,
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW, CM_DRP_CLASS, CM_DRP_DRIVER,
    DIGCF_ALLCLASSES, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA,
};
use windows_sys::Win32::Devices::Usb::{
    DeviceConnected, GUID_DEVINTERFACE_USB_HUB, IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME,
    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, USB_NODE_CONNECTION_INFORMATION_EX,
};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Ioctl::{GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_GET_DEVICE_NUMBER};
use windows_sys::Win32::System::ProcessStatus::{EnumPageFilesW, ENUM_PAGE_FILE_INFORMATION};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::handles::{self, Handle};
use crate::recovery::timed::{in_time, owned, Job, Waited};
use crate::tools::{Args, Output, Tool};
use std::time::Duration;

pub const TOOL: Tool = Tool {
    spec: &support_wire::catalog::USB_PORT,
    run,
};

fn run(args: &Args) -> Result<Output, String> {
    let number = args.number("--disk", u64::MAX, 0, 31)?;
    if number == u64::MAX {
        return Err("--disk N is required".into());
    }
    let port = match in_time(Duration::from_secs(32), None, move || {
        UsbPort::discover(number as u32)
    }) {
        Waited::Done(port) => {
            port.map_err(|reason| format!("USB port topology refused: {reason}"))?
        }
        _ => return Err("USB port topology did not answer within 32 seconds".into()),
    };
    let mut text = port.describe();
    let check = port.clone();
    let refusals = match in_time(Duration::from_secs(15), None, move || check.refusals(&[])) {
        Waited::Done(refusals) => refusals,
        _ => return Err("USB port checks did not answer within 15 seconds".into()),
    };
    let mut result = json!({"topology": port, "refusals": refusals, "cycle": "not requested"});
    if refusals.is_empty() {
        text.push_str("\nCycle checks: ready.");
    } else {
        for reason in &refusals {
            text.push_str(&format!("\nCycle refused: {reason}"));
        }
    }
    if args.switch("--cycle") {
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let outcome = match owned(
            Job::new("USB port cycle", Duration::from_secs(15)),
            None,
            move || port.cycle_checked_until(&[], &worker_cancel),
            drop,
        ) {
            Waited::Done(outcome) => outcome,
            _ => {
                cancel.store(true, std::sync::atomic::Ordering::Release);
                CycleResult::Failed(1460)
            }
        };
        text.push_str(&format!("\nCycle: {}", outcome.describe()));
        result["cycle"] = json!(outcome);
    } else {
        text.push_str("\nCycle: not requested; the topology check was read-only.");
    }
    Ok(Output { text, data: result })
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct UsbPort {
    pub disk_number: u32,
    pub device_instance: String,
    pub vid: u16,
    pub pid: u16,
    pub serial: String,
    pub hub_instance: String,
    pub hub_path: String,
    pub connection_index: u32,
    driver_key: String,
    source_chain: Vec<String>,
    source_descendants: Vec<String>,
    known_disks: Vec<(u32, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub enum CycleResult {
    Cycled(u32),
    Refused(String),
    Failed(u32),
    Pending(String),
    Cancelled(String),
    NoAnswer(String),
}

impl CycleResult {
    pub fn describe(&self) -> String {
        match self {
            Self::Cycled(code) => format!("port cycled (status {code})"),
            Self::Refused(reason) => format!("refused: {reason}"),
            Self::Failed(code) => format!("hub driver failed (error or status {code})"),
            Self::Pending(reason) => format!("pending: {reason}"),
            Self::Cancelled(reason) => format!("cancelled: {reason}"),
            Self::NoAnswer(reason) => format!("no answer: {reason}"),
        }
    }
}

#[derive(Clone, Debug)]
struct Node {
    instance: String,
    parent: Option<u32>,
    class: String,
}

#[derive(Clone, Debug)]
struct DiskNode {
    number: u32,
    node: u32,
}

#[derive(Clone, Debug)]
struct Tree {
    nodes: HashMap<u32, Node>,
    disks: Vec<DiskNode>,
}

impl Tree {
    fn ancestor_chain(&self, mut node: u32) -> Result<Vec<u32>, String> {
        let mut chain = Vec::new();
        for _ in 0..64 {
            if chain.contains(&node) {
                return Err("the device tree has a cycle".into());
            }
            chain.push(node);
            let entry = self
                .nodes
                .get(&node)
                .ok_or("a device tree node is missing")?;
            match entry.parent {
                Some(parent) => node = parent,
                None => return Ok(chain),
            }
        }
        Err("the device tree is too deep to prove".into())
    }

    fn below(&self, node: u32, ancestor: u32) -> Result<bool, String> {
        Ok(self.ancestor_chain(node)?.contains(&ancestor))
    }

    fn source_chain(&self, source: u32, device: u32) -> Result<Vec<u32>, String> {
        let chain = self.ancestor_chain(source)?;
        let end = chain
            .iter()
            .position(|node| *node == device)
            .ok_or("the source disk is not under the USB device")?;
        Ok(chain[..=end].to_vec())
    }

    fn validate(&self, source: u32, device: u32, protected: &[u32]) -> Result<Vec<u32>, String> {
        let chain = self.source_chain(source, device)?;
        for disk in &self.disks {
            if disk.node != source && self.below(disk.node, device)? {
                return Err(format!(
                    "disk {} also belongs to the USB device",
                    disk.number
                ));
            }
            if protected.contains(&disk.number) && self.below(disk.node, device)? {
                return Err(format!(
                    "protected disk {} belongs to the USB port",
                    disk.number
                ));
            }
        }
        for protected_disk in protected {
            if !self.disks.iter().any(|disk| disk.number == *protected_disk) {
                return Err(format!(
                    "protected disk {protected_disk} could not be located"
                ));
            }
        }
        for (node, entry) in &self.nodes {
            if *node == device || !self.below(*node, device)? || chain.contains(node) {
                continue;
            }
            if !self.below(*node, source)? || entry.class != "Volume" {
                return Err(format!(
                    "another function {} is under the USB device",
                    entry.instance
                ));
            }
        }
        Ok(chain)
    }
}

#[derive(Clone, Debug)]
struct Occupant {
    vid: u16,
    pid: u16,
    hub: bool,
    driver_key: String,
}

fn send_with_claim(
    on_send: &dyn Fn() -> bool,
    cycle: impl FnOnce() -> Result<u32, u32>,
) -> CycleResult {
    if !on_send() {
        return CycleResult::Refused("the USB port cycle claim expired before the hub call".into());
    }
    match cycle() {
        Ok(0) => CycleResult::Cycled(0),
        Ok(status) | Err(status) => CycleResult::Failed(status),
    }
}

impl UsbPort {
    pub fn discover(disk_number: u32) -> Result<Self, String> {
        crate::live::reading("the USB device tree and hub ports");
        let _source = handles::source_access("USB port discovery")?;
        let tree = read_tree()?;
        let source = tree
            .disks
            .iter()
            .find(|disk| disk.number == disk_number)
            .ok_or_else(|| format!("disk {disk_number} has no present disk interface"))?
            .node;
        let chain = tree.ancestor_chain(source)?;
        let device = chain
            .iter()
            .copied()
            .find(|node| is_usb_device(&tree.nodes[node].instance))
            .ok_or("the disk is not below a USB device")?;
        let device_entry = &tree.nodes[&device];
        let hub = device_entry
            .parent
            .ok_or("the USB device has no parent hub")?;
        let hub_entry = tree
            .nodes
            .get(&hub)
            .ok_or("the USB parent hub is missing")?;
        let protected = os_protected_disks()?;
        let source_chain = tree.validate(source, device, &protected)?;
        let driver_key = property(device, CM_DRP_DRIVER)?;
        if driver_key.is_empty() {
            return Err("the USB device has no driver key".into());
        }
        let paths = interfaces(&GUID_DEVINTERFACE_USB_HUB)?;
        let hub_path = paths
            .into_iter()
            .find(|(node, _)| *node == hub)
            .map(|(_, path)| path)
            .ok_or("the parent hub has no USB hub interface")?;
        let handle = handles::query(&hub_path)
            .map_err(|code| format!("the parent hub could not be opened (error {code})"))?;
        let mut matches = Vec::new();
        for port in 1..=127 {
            let Ok(occupant) = occupant(&handle, port) else {
                continue;
            };
            if occupant.driver_key.eq_ignore_ascii_case(&driver_key) {
                matches.push((port, occupant));
            }
        }
        if matches.len() != 1 {
            return Err(format!(
                "the hub port could not be proved: {} driver-key matches",
                matches.len()
            ));
        }
        let (connection_index, occupant) = matches.remove(0);
        let (vid, pid, serial) = usb_identity(&device_entry.instance)?;
        check_occupant(&occupant, vid, pid, &driver_key)?;
        let source_descendants = tree
            .nodes
            .iter()
            .filter(|(node, _)| tree.below(**node, source).unwrap_or(false))
            .map(|(_, entry)| entry.instance.clone())
            .collect();
        let known_disks = tree
            .disks
            .iter()
            .map(|disk| (disk.number, tree.nodes[&disk.node].instance.clone()))
            .collect();
        Ok(Self {
            disk_number,
            device_instance: device_entry.instance.clone(),
            vid,
            pid,
            serial,
            hub_instance: hub_entry.instance.clone(),
            hub_path,
            connection_index,
            driver_key,
            source_chain: source_chain
                .into_iter()
                .map(|node| tree.nodes[&node].instance.clone())
                .collect(),
            source_descendants,
            known_disks,
        })
    }

    pub fn describe(&self) -> String {
        format!(
            "Disk {}: USB device {} (VID {:04X}, PID {:04X}, serial {}), hub {}, port {} ({}).",
            self.disk_number,
            self.device_instance,
            self.vid,
            self.pid,
            self.serial,
            self.hub_instance,
            self.connection_index,
            self.hub_path
        )
    }

    pub(crate) fn cycle_checked_until(
        &self,
        protected_disks: &[u32],
        cancel: &std::sync::atomic::AtomicBool,
    ) -> CycleResult {
        self.cycle_checked_with(protected_disks, cancel, &|| true)
    }

    pub(crate) fn cycle_checked_with(
        &self,
        protected_disks: &[u32],
        cancel: &std::sync::atomic::AtomicBool,
        on_send: &dyn Fn() -> bool,
    ) -> CycleResult {
        crate::live::reading("the USB device tree and hub ports before a cycle");
        let handle = match self.checked_hub(protected_disks) {
            Ok(handle) => handle,
            Err(reasons) => return CycleResult::Refused(reasons.join("; ")),
        };
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return CycleResult::Refused("the run was stopped before the hub call".into());
        }
        send_with_claim(on_send, || {
            handles::cycle_usb_port(&handle, self.connection_index)
        })
    }

    pub fn refusals(&self, protected_disks: &[u32]) -> Vec<String> {
        crate::live::reading("the USB device tree and hub ports before a cycle");
        self.checked_hub(protected_disks).err().unwrap_or_default()
    }

    fn checked_hub(&self, protected_disks: &[u32]) -> Result<Handle, Vec<String>> {
        let mut reasons = Vec::new();
        if super::device::elevated() != Some(true) {
            reasons.push("administrator rights are required".into());
        }
        let nodes = read_nodes().map_err(|reason| {
            reasons.push(reason);
            reasons.clone()
        })?;
        let disks = self
            .known_disks
            .iter()
            .filter_map(|(number, instance)| {
                nodes
                    .iter()
                    .find(|(_, entry)| entry.instance.eq_ignore_ascii_case(instance))
                    .map(|(node, _)| DiskNode {
                        number: *number,
                        node: *node,
                    })
            })
            .collect();
        let tree = Tree { nodes, disks };
        let Some(device) = tree
            .nodes
            .iter()
            .find(|(_, entry)| entry.instance.eq_ignore_ascii_case(&self.device_instance))
            .map(|(node, _)| *node)
        else {
            reasons.push("the recorded USB device is no longer present".into());
            return Err(reasons);
        };
        let hub = tree.nodes[&device]
            .parent
            .and_then(|parent| tree.nodes.get(&parent).map(|entry| (parent, entry)));
        match hub {
            None => reasons.push("the recorded parent hub is no longer present".into()),
            Some((_, entry)) if !entry.instance.eq_ignore_ascii_case(&self.hub_instance) => {
                reasons.push("the USB device moved to another hub".into());
            }
            _ => {}
        }
        let mut protected: Vec<u32> = self
            .known_disks
            .iter()
            .filter(|(number, _)| *number != self.disk_number)
            .map(|(number, _)| *number)
            .collect();
        protected.extend_from_slice(protected_disks);
        protected.sort_unstable();
        protected.dedup();
        for disk in &tree.disks {
            match tree.below(disk.node, device) {
                Ok(true) => {
                    if protected.contains(&disk.number) {
                        reasons.push(format!(
                            "protected disk {} belongs to the USB port",
                            disk.number
                        ));
                    }
                    if disk.number != self.disk_number {
                        reasons.push(format!(
                            "disk {} also belongs to the USB device",
                            disk.number
                        ));
                    }
                }
                Ok(false) => {}
                Err(reason) => reasons.push(reason),
            }
        }
        for number in &protected {
            if !tree.disks.iter().any(|disk| disk.number == *number) {
                reasons.push(format!("protected disk {number} could not be located"));
            }
        }
        let allowed: HashSet<&str> = self
            .source_chain
            .iter()
            .chain(&self.source_descendants)
            .map(String::as_str)
            .collect();
        for (node, entry) in &tree.nodes {
            if *node != device && !allowed.contains(entry.instance.as_str()) {
                match tree.below(*node, device) {
                    Ok(true) => reasons.push(format!(
                        "another function {} is under the USB device",
                        entry.instance
                    )),
                    Ok(false) => {}
                    Err(reason) => reasons.push(reason),
                }
            }
        }
        match interfaces(&GUID_DEVINTERFACE_USB_HUB) {
            Ok(paths) => {
                if !hub.is_some_and(|(node, _)| {
                    paths.iter().any(|(found, path)| {
                        *found == node && path.eq_ignore_ascii_case(&self.hub_path)
                    })
                }) {
                    reasons.push("the hub interface changed".into());
                }
            }
            Err(reason) => reasons.push(reason),
        }
        let handle = match handles::query(&self.hub_path) {
            Ok(handle) => Some(handle),
            Err(code) => {
                reasons.push(format!("the parent hub could not be opened (error {code})"));
                None
            }
        };
        if let Some(handle) = &handle {
            match occupant(handle, self.connection_index) {
                Ok(now) => {
                    if let Err(reason) = check_occupant(&now, self.vid, self.pid, &self.driver_key)
                    {
                        reasons.push(reason);
                    }
                }
                Err(reason) => reasons.push(reason),
            }
        }
        if reasons.is_empty() {
            Ok(handle.expect("a checked port has a hub handle"))
        } else {
            reasons.sort();
            reasons.dedup();
            Err(reasons)
        }
    }
}

fn is_usb_device(instance: &str) -> bool {
    let upper = instance.to_ascii_uppercase();
    let mut parts = upper.split('\\');
    parts.next() == Some("USB")
        && parts.next().is_some_and(|part| {
            part.starts_with("VID_") && part.contains("&PID_") && !part.contains("&MI_")
        })
}

fn usb_identity(instance: &str) -> Result<(u16, u16, String), String> {
    let mut parts = instance.split('\\');
    let _enumerator = parts.next();
    let hardware = parts
        .next()
        .ok_or("the USB device has no hardware ID")?
        .to_ascii_uppercase();
    let serial = parts
        .next()
        .ok_or("the USB device has no instance serial")?
        .to_string();
    let vid = hardware
        .strip_prefix("VID_")
        .and_then(|part| part.get(..4))
        .and_then(|hex| u16::from_str_radix(hex, 16).ok())
        .ok_or("the USB device has no VID")?;
    let pid = hardware
        .split("&PID_")
        .nth(1)
        .and_then(|part| part.get(..4))
        .and_then(|hex| u16::from_str_radix(hex, 16).ok())
        .ok_or("the USB device has no PID")?;
    if serial.is_empty() || serial.contains('&') {
        return Err("no serial; the port occupant cannot be proved".into());
    }
    Ok((vid, pid, serial))
}

fn check_occupant(occupant: &Occupant, vid: u16, pid: u16, driver_key: &str) -> Result<(), String> {
    if occupant.hub {
        return Err("the USB device on the port is a hub".into());
    }
    if occupant.vid != vid
        || occupant.pid != pid
        || !occupant.driver_key.eq_ignore_ascii_case(driver_key)
    {
        return Err("the port's current occupant is not the recorded USB device".into());
    }
    Ok(())
}

struct DeviceSet(isize);

impl Drop for DeviceSet {
    fn drop(&mut self) {
        // SAFETY: the set came from SetupDiGetClassDevsW and is released once.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

fn device_set(guid: Option<&GUID>, flags: u32) -> Result<DeviceSet, String> {
    // SAFETY: a static GUID or null is passed, with no enumerator or window.
    let set = unsafe {
        SetupDiGetClassDevsW(
            guid.map_or(null(), |value| value as *const GUID),
            null(),
            null_mut(),
            flags,
        )
    };
    if set == -1 {
        return Err(format!(
            "Windows did not list the device tree (error {})",
            unsafe { GetLastError() }
        ));
    }
    Ok(DeviceSet(set))
}

fn interfaces(guid: &GUID) -> Result<Vec<(u32, String)>, String> {
    crate::live::reading("device interfaces");
    let set = device_set(Some(guid), DIGCF_DEVICEINTERFACE | DIGCF_PRESENT)?;
    let mut found = Vec::new();
    for index in 0..4096u32 {
        let mut data = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: the device set and GUID are valid, and data is sized.
        if unsafe { SetupDiEnumDeviceInterfaces(set.0, null(), guid, index, &mut data) } == 0 {
            // SAFETY: reads the failing call's last error.
            let error = unsafe { GetLastError() };
            if error == ERROR_NO_MORE_ITEMS {
                return Ok(found);
            }
            return Err(format!(
                "device interface enumeration failed (error {error})"
            ));
        }
        let mut required = 0u32;
        // SAFETY: this size query deliberately provides no output buffer.
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(set.0, &data, null_mut(), 0, &mut required, null_mut())
        };
        if !(8..=8192).contains(&required) {
            return Err("a device interface path has an invalid length".into());
        }
        let mut buffer = vec![0u64; (required as usize).div_ceil(8)];
        let detail = buffer
            .as_mut_ptr()
            .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        let mut info = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: detail is aligned, sized to required bytes and its header is initialized.
        let ok = unsafe {
            (*detail).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            SetupDiGetDeviceInterfaceDetailW(set.0, &data, detail, required, null_mut(), &mut info)
        };
        if ok == 0 {
            return Err(format!(
                "device interface path could not be read (error {})",
                unsafe { GetLastError() }
            ));
        }
        // SAFETY: the API wrote a NUL-terminated UTF-16 path into this bounded buffer.
        let path = unsafe {
            let start = std::ptr::addr_of!((*detail).DevicePath).cast::<u16>();
            let words = (required as usize - 4) / 2;
            let units = std::slice::from_raw_parts(start, words);
            let end = units.iter().position(|unit| *unit == 0).unwrap_or(words);
            String::from_utf16_lossy(&units[..end])
        };
        found.push((info.DevInst, path));
    }
    Err("too many device interfaces to prove the USB port".into())
}

fn read_tree() -> Result<Tree, String> {
    crate::live::reading("the device tree and disk interfaces");
    let nodes = read_nodes()?;
    let mut disks = Vec::new();
    for (node, path) in interfaces(&GUID_DEVINTERFACE_DISK)? {
        let handle = handles::query(&path)
            .map_err(|code| format!("a disk interface could not be opened (error {code})"))?;
        let reply =
            handles::ioctl(&handle, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], 12).map_err(|code| {
                format!("a disk interface's number could not be read (error {code})")
            })?;
        let number = reply
            .get(4..8)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or("a disk interface returned no disk number")?;
        if !nodes.contains_key(&node) {
            return Err("a disk interface is missing from the device tree".into());
        }
        disks.push(DiskNode { number, node });
    }
    Ok(Tree { nodes, disks })
}

fn read_nodes() -> Result<HashMap<u32, Node>, String> {
    crate::live::reading("the device tree");
    let set = device_set(None, DIGCF_ALLCLASSES | DIGCF_PRESENT)?;
    let mut nodes = HashMap::new();
    for index in 0..16384u32 {
        let mut info = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: set and info are valid for this enumeration call.
        if unsafe { SetupDiEnumDeviceInfo(set.0, index, &mut info) } == 0 {
            // SAFETY: reads the failing call's last error.
            let error = unsafe { GetLastError() };
            if error == ERROR_NO_MORE_ITEMS {
                break;
            }
            return Err(format!("device tree enumeration failed (error {error})"));
        }
        let mut parent = 0u32;
        // SAFETY: DevInst came from the live device set.
        let parent =
            (unsafe { CM_Get_Parent(&mut parent, info.DevInst, 0) } == 0).then_some(parent);
        nodes.insert(
            info.DevInst,
            Node {
                instance: node_id(info.DevInst)?,
                parent,
                class: property(info.DevInst, CM_DRP_CLASS).unwrap_or_default(),
            },
        );
    }
    if nodes.len() == 16384 {
        return Err("too many device nodes to prove the USB port".into());
    }
    Ok(nodes)
}

fn node_id(node: u32) -> Result<String, String> {
    let mut units = [0u16; 1024];
    // SAFETY: node is from SetupAPI, and units is writable for its stated length.
    if unsafe { CM_Get_Device_IDW(node, units.as_mut_ptr(), units.len() as u32, 0) } != 0 {
        return Err("a device's instance ID could not be read".into());
    }
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    Ok(String::from_utf16_lossy(&units[..end]))
}

fn property(node: u32, key: u32) -> Result<String, String> {
    let mut units = [0u16; 1024];
    let mut kind = 0u32;
    let mut length = (units.len() * 2) as u32;
    // SAFETY: node is from SetupAPI, and units is writable for length bytes.
    let status = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            node,
            key,
            &mut kind,
            units.as_mut_ptr().cast::<c_void>(),
            &mut length,
            0,
        )
    };
    if status != 0 {
        return Err(format!(
            "a device property could not be read (code {status})"
        ));
    }
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    Ok(String::from_utf16_lossy(&units[..end]))
}

fn occupant(hub: &Handle, port: u32) -> Result<Occupant, String> {
    crate::live::reading("a USB hub port's connection information");
    let input = port.to_le_bytes();
    let reply = handles::ioctl(
        hub,
        IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
        &input,
        std::mem::size_of::<USB_NODE_CONNECTION_INFORMATION_EX>(),
    )
    .map_err(|code| format!("hub port {port} connection query failed (error {code})"))?;
    if reply.len() < std::mem::size_of::<USB_NODE_CONNECTION_INFORMATION_EX>() {
        return Err(format!("hub port {port} gave a short connection reply"));
    }
    // SAFETY: the length was checked and the packed reply can be copied unaligned.
    let info = unsafe {
        std::ptr::read_unaligned(reply.as_ptr().cast::<USB_NODE_CONNECTION_INFORMATION_EX>())
    };
    if info.ConnectionStatus != DeviceConnected {
        return Err(format!("hub port {port} has no connected device"));
    }
    let descriptor = info.DeviceDescriptor;
    let key_reply = handles::ioctl(
        hub,
        IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME,
        &input,
        1032,
    )
    .map_err(|code| format!("hub port {port} driver-key query failed (error {code})"))?;
    if key_reply.len() < 10 {
        return Err(format!("hub port {port} gave no driver key"));
    }
    let actual = u32::from_le_bytes(key_reply[4..8].try_into().unwrap()) as usize;
    if actual < 10 || actual > key_reply.len() || !actual.is_multiple_of(2) {
        return Err(format!("hub port {port} gave an invalid driver key"));
    }
    let units: Vec<u16> = key_reply[8..actual]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| u16::from_le_bytes(*bytes))
        .take_while(|unit| *unit != 0)
        .collect();
    let driver_key = String::from_utf16_lossy(&units);
    if driver_key.is_empty() {
        return Err(format!("hub port {port} gave an empty driver key"));
    }
    Ok(Occupant {
        vid: descriptor.idVendor,
        pid: descriptor.idProduct,
        hub: info.DeviceIsHub,
        driver_key,
    })
}

fn os_protected_disks() -> Result<Vec<u32>, String> {
    crate::live::reading("system, program and page-file disk locations");
    let program =
        std::env::current_exe().map_err(|e| format!("the program path is unknown: {e}"))?;
    let mut windows = [0u16; 1024];
    // SAFETY: windows is writable for the stated number of UTF-16 units.
    let length = unsafe { GetSystemWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) };
    if length == 0 || length as usize >= windows.len() {
        return Err("the Windows directory could not be located".into());
    }
    let system = String::from_utf16_lossy(&windows[..length as usize]);
    let mut protected = Vec::new();
    for (name, path) in [
        ("program", program.as_path()),
        ("system", Path::new(&system)),
    ] {
        let disks = super::device::disks_of_path(path)
            .map_err(|reason| format!("the {name} disk could not be located: {reason}"))?;
        if disks.is_empty() {
            return Err(format!("the {name} volume has no physical disk"));
        }
        protected.extend(disks);
    }
    let mut page_files = PageFiles::default();
    // SAFETY: the callback writes only to the vector passed as its context until return.
    let ok = unsafe {
        EnumPageFilesW(
            Some(page_file_callback),
            (&mut page_files as *mut PageFiles).cast::<c_void>(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "page-file locations could not be read (error {})",
            unsafe { GetLastError() }
        ));
    }
    if page_files.invalid {
        return Err("a page-file path was too long to verify".into());
    }
    for page_file in page_files.paths {
        let path = normalize_page_file_path(&page_file)
            .ok_or_else(|| format!("page-file location {page_file} is not a drive path"))?;
        let disks = super::device::disks_of_path(Path::new(&path))
            .map_err(|reason| format!("a page-file disk could not be located: {reason}"))?;
        if disks.is_empty() {
            return Err("a page-file volume has no physical disk".into());
        }
        protected.extend(disks);
    }
    protected.sort_unstable();
    protected.dedup();
    Ok(protected)
}

#[derive(Default)]
struct PageFiles {
    paths: Vec<String>,
    invalid: bool,
}

unsafe extern "system" fn page_file_callback(
    context: *mut c_void,
    _info: *mut ENUM_PAGE_FILE_INFORMATION,
    filename: *const u16,
) -> i32 {
    if context.is_null() || filename.is_null() {
        return 0;
    }
    // SAFETY: Windows supplies a NUL-terminated filename for this callback.
    let mut length = 0usize;
    while length < 1024 && unsafe { *filename.add(length) } != 0 {
        length += 1;
    }
    if length == 1024 {
        unsafe { &mut *context.cast::<PageFiles>() }.invalid = true;
        return 0;
    }
    // SAFETY: the context is the live vector passed to EnumPageFilesW, and length is bounded.
    let value = unsafe { std::slice::from_raw_parts(filename, length) };
    unsafe { &mut *context.cast::<PageFiles>() }
        .paths
        .push(String::from_utf16_lossy(value));
    1
}

fn normalize_page_file_path(path: &str) -> Option<String> {
    let path = path
        .strip_prefix("\\??\\")
        .or_else(|| path.strip_prefix("\\\\?\\"))
        .unwrap_or(path);
    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return Some(path.to_owned());
    }
    crate::live::reading("DOS drive-to-device mappings");
    for letter in 'A'..='Z' {
        let name = handles::wide(&format!("{letter}:"));
        let mut target = [0u16; 1024];
        // SAFETY: name is NUL-terminated and target is writable for the stated length.
        let length =
            unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if length == 0 || length as usize >= target.len() {
            continue;
        }
        let end = target
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(length as usize);
        let device = String::from_utf16_lossy(&target[..end]);
        if let Some(suffix) = path
            .get(..device.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(&device))
            .and_then(|_| path.get(device.len()..))
        {
            if suffix.starts_with('\\') {
                return Some(format!("{letter}:{suffix}"));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_send_claim_never_calls_the_hub() {
        let result = send_with_claim(&|| false, || panic!("hub call reached"));
        assert!(matches!(result, CycleResult::Refused(_)));
        assert_eq!(send_with_claim(&|| true, || Ok(0)), CycleResult::Cycled(0));
    }

    fn tree(extra: Option<(u32, u32, &str, Option<u32>)>) -> Tree {
        let mut nodes = HashMap::from([
            (
                1,
                Node {
                    instance: "USB\\ROOT_HUB30\\HUB".into(),
                    parent: None,
                    class: "USB".into(),
                },
            ),
            (
                2,
                Node {
                    instance: "USB\\VID_1234&PID_5678\\SERIAL".into(),
                    parent: Some(1),
                    class: "USB".into(),
                },
            ),
            (
                3,
                Node {
                    instance: "USBSTOR\\DISK\\SOURCE".into(),
                    parent: Some(2),
                    class: "SCSIAdapter".into(),
                },
            ),
            (
                4,
                Node {
                    instance: "SCSI\\DISK\\SOURCE".into(),
                    parent: Some(3),
                    class: "DiskDrive".into(),
                },
            ),
            (
                5,
                Node {
                    instance: "STORAGE\\VOLUME\\SOURCE".into(),
                    parent: Some(4),
                    class: "Volume".into(),
                },
            ),
            (
                6,
                Node {
                    instance: "PCI\\SYSTEM".into(),
                    parent: None,
                    class: "System".into(),
                },
            ),
            (
                7,
                Node {
                    instance: "SCSI\\DISK\\SYSTEM".into(),
                    parent: Some(6),
                    class: "DiskDrive".into(),
                },
            ),
        ]);
        let mut disks = vec![
            DiskNode { number: 3, node: 4 },
            DiskNode { number: 0, node: 7 },
        ];
        if let Some((node, parent, class, disk)) = extra {
            nodes.insert(
                node,
                Node {
                    instance: format!("TEST\\{node}"),
                    parent: Some(parent),
                    class: class.into(),
                },
            );
            if let Some(number) = disk {
                disks.push(DiskNode { number, node });
            }
        }
        Tree { nodes, disks }
    }

    #[test]
    fn a_single_storage_function_with_its_volume_is_allowed() {
        assert_eq!(tree(None).validate(4, 2, &[0]).unwrap(), vec![4, 3, 2]);
        assert!(is_usb_device("USB\\VID_1234&PID_5678\\SERIAL"));
        assert!(!is_usb_device("USB\\VID_1234&PID_5678&MI_00\\SERIAL"));
        assert_eq!(
            usb_identity("USB\\VID_1234&PID_5678\\SERIAL").unwrap(),
            (0x1234, 0x5678, "SERIAL".into())
        );
    }

    #[test]
    fn a_location_derived_instance_cannot_prove_the_occupant() {
        for instance in ["5&1d4e0f6a&0&3", "5&2d4e3f1a&1&3", "X&Y", "&"] {
            assert!(usb_identity(&format!("USB\\VID_1234&PID_5678\\{instance}"))
                .unwrap_err()
                .contains("no serial"));
        }
        assert!(usb_identity("USB\\VID_1234&PID_5678\\SERIAL").is_ok());
    }

    #[test]
    #[ignore = "reads only the local Windows device tree"]
    fn setupdi_lists_the_root_devnode() {
        let nodes = read_nodes().unwrap();
        assert!(nodes
            .values()
            .any(|node| node.instance.eq_ignore_ascii_case("HTREE\\ROOT\\0")));
    }

    #[test]
    fn another_function_disk_or_protected_disk_is_refused() {
        assert!(tree(Some((8, 2, "USB", None)))
            .validate(4, 2, &[0])
            .unwrap_err()
            .contains("another function"));
        assert!(tree(Some((8, 2, "DiskDrive", Some(9))))
            .validate(4, 2, &[0])
            .unwrap_err()
            .contains("disk 9"));
        assert!(tree(None)
            .validate(4, 2, &[0, 3])
            .unwrap_err()
            .contains("protected disk 3"));
    }

    #[test]
    fn a_page_file_path_must_be_a_drive_path() {
        assert_eq!(
            normalize_page_file_path("\\??\\C:\\pagefile.sys"),
            Some("C:\\pagefile.sys".into())
        );
    }

    #[test]
    fn a_hub_or_changed_occupant_is_refused() {
        let mut port = Occupant {
            vid: 0x1234,
            pid: 0x5678,
            hub: false,
            driver_key: "USB\\0001".into(),
        };
        assert!(check_occupant(&port, 0x1234, 0x5678, "usb\\0001").is_ok());
        port.hub = true;
        assert!(check_occupant(&port, 0x1234, 0x5678, "USB\\0001")
            .unwrap_err()
            .contains("hub"));
        port.hub = false;
        port.driver_key = "USB\\0002".into();
        assert!(check_occupant(&port, 0x1234, 0x5678, "USB\\0001")
            .unwrap_err()
            .contains("current occupant"));
    }
}
