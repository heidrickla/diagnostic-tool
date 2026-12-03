//! A PowerShell process tree attached to a Windows pseudoconsole.
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use support_wire::limits::{CONSOLE_INPUT_WRITE, CONSOLE_UNACKED};
use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, GetProcessId,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, INFINITE,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

const OUTPUT_READ: usize = 4096;

fn win(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn hresult(result: i32) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::from_raw_os_error(result))
    } else {
        Ok(())
    }
}

fn pipe() -> io::Result<(File, File)> {
    let (mut read, mut write) = (null_mut(), null_mut());
    win(unsafe { CreatePipe(&mut read, &mut write, null(), 0) })?;
    Ok(unsafe { (File::from_raw_handle(read), File::from_raw_handle(write)) })
}

/// One shell's kill-on-close job. A terminated job is spent: Windows counts a process out
/// when its termination is requested, before it exits, and can refuse new processes then.
pub(super) struct Job(OwnedHandle);

impl Job {
    pub(super) fn new() -> io::Result<Self> {
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        win(unsafe {
            SetInformationJobObject(
                handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        })?;
        Ok(Self(handle))
    }

    fn handle(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    fn terminate(&self) -> io::Result<()> {
        win(unsafe { TerminateJobObject(self.handle(), 1) })
    }

    pub(super) fn contains(&self, pid: u32) -> io::Result<bool> {
        let process = crate::pipe_security::open_process(pid, 0)?;
        let mut inside = 0;
        win(unsafe { IsProcessInJob(process.as_raw_handle(), self.handle(), &mut inside) })?;
        Ok(inside != 0)
    }

    fn active(&self) -> io::Result<u32> {
        let mut stats = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        win(unsafe {
            QueryInformationJobObject(
                self.handle(),
                JobObjectBasicAccountingInformation,
                std::ptr::from_mut(&mut stats).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        })?;
        Ok(stats.ActiveProcesses)
    }
}

struct Pseudoconsole(HPCON);

impl Pseudoconsole {
    fn new(input: &File, output: &File) -> io::Result<Self> {
        let mut console = 0;
        hresult(unsafe {
            CreatePseudoConsole(
                COORD { X: 80, Y: 25 },
                input.as_raw_handle(),
                output.as_raw_handle(),
                0,
                &mut console,
            )
        })?;
        Ok(Self(console))
    }
}

impl Drop for Pseudoconsole {
    fn drop(&mut self) {
        unsafe { ClosePseudoConsole(self.0) };
    }
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new(console: &Pseudoconsole) -> io::Result<Self> {
        let mut size = 0;
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
        win(unsafe {
            InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), 1, 0, &mut size)
        })?;
        let mut attributes = Self(buffer);
        win(unsafe {
            UpdateProcThreadAttribute(
                attributes.pointer(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                console.0 as *const c_void,
                size_of::<HPCON>(),
                null_mut(),
                null(),
            )
        })?;
        Ok(attributes)
    }

    fn pointer(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

fn spawn(script: &str, console: &Pseudoconsole, job: &Job) -> io::Result<OwnedHandle> {
    let application = crate::runner::powershell_path()?;
    let executable: Vec<_> = application.as_os_str().encode_wide().chain([0]).collect();
    let script = STANDARD.encode(
        script
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let mut command: Vec<_> = format!(
        "\"{}\" -NoLogo -NoProfile -NoExit -EncodedCommand {script}",
        application.display()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut attributes = Attributes::new(console)?;
    let mut start = STARTUPINFOEXW::default();
    start.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // Null standard handles let ConPTY initialize its own streams even
    // when Windows would otherwise duplicate redirected parent streams.
    start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    start.lpAttributeList = attributes.pointer();
    let mut child = PROCESS_INFORMATION::default();
    win(unsafe {
        CreateProcessW(
            executable.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
            null(),
            null(),
            &start.StartupInfo,
            &mut child,
        )
    })?;
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(child.hProcess),
            OwnedHandle::from_raw_handle(child.hThread),
        )
    };
    if let Err(error) =
        win(unsafe { AssignProcessToJobObject(job.handle(), process.as_raw_handle()) })
    {
        // An unassigned process is still suspended and the job cannot clean it up.
        unsafe {
            TerminateProcess(process.as_raw_handle(), 1);
            WaitForSingleObject(process.as_raw_handle(), 5000);
        }
        return Err(error);
    }
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    Ok(process)
}

struct Output {
    data: Receiver<Vec<u8>>,
    discarded: Arc<AtomicUsize>,
    worker: Option<JoinHandle<()>>,
}

impl Output {
    fn start(mut pipe: File, pending_reads: usize) -> io::Result<Self> {
        let (sender, data) = mpsc::sync_channel(pending_reads);
        let discarded = Arc::new(AtomicUsize::new(0));
        let count = discarded.clone();
        let worker = thread::Builder::new()
            .name("console-output".into())
            .spawn(move || {
                let mut buffer = [0; OUTPUT_READ];
                // This thread continues to drain while ConPTY closes, even with a full queue.
                while let Ok(n) = pipe.read(&mut buffer) {
                    if n == 0 {
                        break;
                    }
                    match sender.try_send(buffer[..n].to_vec()) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(_)) => {
                            count.fetch_add(n, Ordering::Relaxed);
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    }
                }
            })?;
        Ok(Self {
            data,
            discarded,
            worker: Some(worker),
        })
    }

    fn join(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.join();
    }
}

struct Input {
    requests: Option<SyncSender<Vec<u8>>>,
    completed: Receiver<io::Result<usize>>,
    worker: Option<JoinHandle<()>>,
    busy: bool,
}

impl Input {
    fn start(mut pipe: File) -> io::Result<Self> {
        let (requests, writes) = mpsc::sync_channel::<Vec<u8>>(1);
        let (results, completed) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("console-input".into())
            .spawn(move || {
                while let Ok(bytes) = writes.recv() {
                    if results.send(pipe.write(&bytes)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            requests: Some(requests),
            completed,
            worker: Some(worker),
            busy: false,
        })
    }

    fn cancel(&self) {
        if let Some(worker) = &self.worker {
            unsafe { CancelSynchronousIo(worker.as_raw_handle()) };
        }
    }

    fn join(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) struct Terminal {
    job: Option<Job>,
    process: Option<OwnedHandle>,
    console: Option<Pseudoconsole>,
    input: Input,
    output: Output,
}

impl Terminal {
    /// This shell's job, until teardown.
    pub(super) fn job(&self) -> Option<&Job> {
        self.job.as_ref()
    }

    pub(super) fn pid(&self) -> io::Result<u32> {
        let process = self.process.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        let pid = unsafe { GetProcessId(process.as_raw_handle()) };
        if pid == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }

    /// Starts PowerShell in a new job of its own; the job ends with this shell.
    pub(super) fn start(script: &str) -> io::Result<Self> {
        let job = Job::new()?;
        let (in_read, in_write) = pipe()?;
        let (out_read, out_write) = pipe()?;
        let output = Output::start(out_read, CONSOLE_UNACKED / OUTPUT_READ)?;
        let console = Pseudoconsole::new(&in_read, &out_write);
        drop(out_write);
        drop(in_read);
        let console = console?;
        let input = Input::start(in_write)?;
        let mut terminal = Self {
            job: Some(job),
            process: None,
            console: Some(console),
            input,
            output,
        };
        terminal.process = Some(spawn(
            script,
            terminal.console.as_ref().unwrap(),
            terminal.job.as_ref().unwrap(),
        )?);
        Ok(terminal)
    }

    pub(super) fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        if cols == 0 || rows == 0 || cols > i16::MAX as u16 || rows > i16::MAX as u16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid console size",
            ));
        }
        let console = self.console.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        hresult(unsafe {
            ResizePseudoConsole(
                console.0,
                COORD {
                    X: cols as i16,
                    Y: rows as i16,
                },
            )
        })
    }

    pub(super) fn write(&mut self, data: Vec<u8>) -> io::Result<()> {
        if data.is_empty() || data.len() > CONSOLE_INPUT_WRITE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid console write size",
            ));
        }
        if self.input.busy {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.input
            .requests
            .as_ref()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .try_send(data)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.input.busy = true;
        Ok(())
    }

    pub(super) fn written(&mut self) -> Option<io::Result<usize>> {
        if !self.input.busy {
            return None;
        }
        let result = match self.input.completed.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err(io::ErrorKind::BrokenPipe.into()),
        };
        self.input.busy = false;
        Some(result)
    }

    pub(super) fn cancel_write(&self) {
        self.input.cancel();
    }

    pub(super) fn output(&self) -> Option<Vec<u8>> {
        self.output.data.try_recv().ok()
    }

    pub(super) fn overflowed(&self) -> bool {
        self.output.discarded.load(Ordering::Relaxed) != 0
    }

    pub(super) fn take_discarded(&self) -> usize {
        self.output.discarded.swap(0, Ordering::Relaxed)
    }

    pub(super) fn exit_code(&self) -> io::Result<Option<u32>> {
        let process = self.process.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                win(unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) })?;
                Ok(Some(code))
            }
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("unexpected console process wait result")),
        }
    }

    pub(super) fn teardown(&mut self) -> io::Result<u32> {
        let job = self.job.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let terminated = match job.terminate() {
            Ok(()) => Ok(job),
            Err(error) => {
                // Closing the kill-on-close job stops its processes before ConPTY closes.
                drop(job);
                Err(error)
            }
        };
        self.input.requests.take();
        self.cancel_write();
        drop(self.console.take());
        self.output.join();
        self.cancel_write();
        self.input.join();
        if let Some(process) = &self.process {
            // The helper can release the run channel only after this shell has exited.
            if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }
        }
        Self::wait_for_exit(&terminated?)
    }

    fn wait_for_exit(job: &Job) -> io::Result<u32> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let active = job.active()?;
            if active == 0 || Instant::now() >= until {
                return Ok(active);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if self.job.is_some() {
            let _ = self.teardown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};

    fn await_value<T>(mut check: impl FnMut() -> Option<T>) -> T {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(value) = check() {
                return value;
            }
            assert!(
                Instant::now() < until,
                "console did not reach expected state"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn local_console_pipe_and_job_handles_are_non_inheritable() {
        let (read, write) = pipe().unwrap();
        let job = Job::new().unwrap();
        for handle in [job.handle(), read.as_raw_handle(), write.as_raw_handle()] {
            let mut flags = 0;
            win(unsafe { GetHandleInformation(handle, &mut flags) }).unwrap();
            assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        }
    }

    #[test]
    fn the_output_drain_finishes_with_a_saturated_queue() {
        let (read, mut write) = pipe().unwrap();
        let mut output = Output::start(read, 1).unwrap();
        let original = [b'x'; 8 * OUTPUT_READ];
        write.write_all(&original).unwrap();
        drop(write);
        output.join();
        let retained = output.data.try_recv().unwrap();
        let discarded = output.discarded.load(Ordering::Relaxed);
        assert!(discarded > 0);
        assert_eq!(retained.len() + discarded, original.len());
    }

    #[test]
    fn conpty_reports_powershell_exit_and_stops_its_descendants() {
        let mut terminal = Terminal::start(
            "$shell = (Get-Process -Id $PID).Path; $child = Start-Process -FilePath $shell -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 120' -NoNewWindow -PassThru; [Console]::WriteLine(\"child ready $($child.Id).\")",
        ).unwrap();
        let mut output = Vec::new();
        let child_pid = await_value(|| {
            if let Some(bytes) = terminal.output() {
                output.extend(bytes);
            }
            let text = String::from_utf8_lossy(&output);
            let (_, rest) = text.split_once("child ready ")?;
            rest.split_once('.')?.0.parse::<u32>().ok()
        });
        // Held open so the pid cannot be reused before the exit is seen.
        let child =
            crate::pipe_security::open_process(child_pid, super::super::link::SYNCHRONIZE).unwrap();
        let job = terminal.job().unwrap();
        assert!(job.contains(child_pid).unwrap());
        assert!(job.active().unwrap() >= 2);
        terminal.resize(100, 30).unwrap();
        assert_eq!(
            terminal
                .write(vec![b' '; CONSOLE_INPUT_WRITE + 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        terminal.write(b"exit 3\r".to_vec()).unwrap();
        assert_eq!(
            terminal.write(vec![b'x']).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(await_value(|| terminal.written()).unwrap(), 7);
        assert_eq!(await_value(|| terminal.exit_code().unwrap()), 3);
        assert_eq!(terminal.teardown().unwrap(), 0);
        // The job's count drops when termination is requested, so the exit is awaited itself.
        assert_eq!(
            unsafe { WaitForSingleObject(child.as_raw_handle(), 5000) },
            WAIT_OBJECT_0
        );

        // The next shell starts at once, in a job of its own.
        let mut reopened = Terminal::start("exit 0").unwrap();
        assert_eq!(await_value(|| reopened.exit_code().unwrap()), 0);
        assert_eq!(reopened.teardown().unwrap(), 0);
    }
}
