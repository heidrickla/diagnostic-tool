use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use support_wire::{
    envelope::WIRE_VERSION,
    ids::{Fingerprint, InstanceId, MachineKey, Nonce, ResumeToken, Signature},
    seal::SealingKey,
    session::{AppHello, Proof},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
    Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH},
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath},
};
use zeroize::{Zeroize, Zeroizing};

const SEED_BYTES: usize = 32;
const PROTECTED_MAX: u64 = 16 * 1024;

pub(super) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("OS randomness unavailable"))?;
    Ok(bytes)
}

pub(super) struct Identity {
    key: Ed25519KeyPair,
    instance: InstanceId,
    boot_ms: u64,
}

impl Identity {
    pub(super) fn load() -> io::Result<Self> {
        Self::from_path(&machine_path()?)
    }

    pub(super) fn from_path(path: &Path) -> io::Result<Self> {
        let seed = match read_seed(path) {
            Ok(seed) => seed,
            Err(error) if error.kind() == io::ErrorKind::NotFound => create_seed(path)?,
            Err(error) => return Err(error),
        };
        let key = Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid machine key"))?;
        static INSTANCE: OnceLock<InstanceId> = OnceLock::new();
        if INSTANCE.get().is_none() {
            let _ = INSTANCE.set(InstanceId(random()?));
        }
        let instance = *INSTANCE.get().expect("process identity initialized");
        Ok(Self {
            key,
            instance,
            boot_ms: boot_ms()?,
        })
    }

    #[cfg(all(test, debug_assertions))]
    pub(super) fn fixture(seed: [u8; 32]) -> Self {
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        Self {
            key,
            instance: InstanceId([77; 16]),
            boot_ms: 1,
        }
    }

    pub(super) fn public(&self) -> MachineKey {
        MachineKey(
            self.key
                .public_key()
                .as_ref()
                .try_into()
                .expect("Ed25519 public key"),
        )
    }

    /// The SHA-256 of the public key, as the relay names this machine.
    pub(super) fn fingerprint(&self) -> Fingerprint {
        let fingerprint = digest(&SHA256, &self.public().0);
        Fingerprint(fingerprint.as_ref().try_into().expect("SHA-256 digest"))
    }

    pub(super) fn proof(&self, nonce: Nonce) -> Proof {
        Proof {
            signature: Signature(
                self.key
                    .sign(&nonce.0)
                    .as_ref()
                    .try_into()
                    .expect("Ed25519 signature"),
            ),
        }
    }

    pub(super) fn hello(&self, sealing_key: SealingKey, resume: Option<&ResumeToken>) -> AppHello {
        AppHello {
            wire: WIRE_VERSION,
            app_version: env!("CARGO_PKG_VERSION").into(),
            machine_key: self.public(),
            instance_id: self.instance,
            boot_ms: self.boot_ms,
            resume: resume.map(|token| ResumeToken::new(*token.as_bytes())),
            sealing_key,
        }
    }

    pub(super) fn words(&self) -> String {
        words(self.public())
    }
}

fn words(key: MachineKey) -> String {
    let fingerprint = digest(&SHA256, &key.0);
    let first = u64::from_be_bytes(fingerprint.as_ref()[..8].try_into().unwrap()) >> 9;
    let dictionary = bip0039::language::English::words();
    (0..5)
        .rev()
        .map(|i| dictionary[((first >> (i * 11)) & 2047) as usize])
        .collect::<Vec<_>>()
        .join(" ")
}

fn machine_path() -> io::Result<PathBuf> {
    #[cfg(feature = "e2e")]
    if let Some(dir) = super::e2e::key_dir() {
        return Ok(dir.join("machine.key"));
    }
    let mut wide = null_mut();
    // SAFETY: the known-folder API returns a NUL-terminated allocation on success.
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, null_mut(), &mut wide) };
    if result < 0 || wide.is_null() {
        return Err(io::Error::other("Local AppData unavailable"));
    }
    let mut len = 0;
    let folder = unsafe {
        while *wide.add(len) != 0 {
            len += 1;
        }
        let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(wide, len));
        CoTaskMemFree(wide.cast());
        path
    };
    Ok(PathBuf::from(folder)
        .join("DiagnosticTool")
        .join("machine.key"))
}

fn read_seed(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut protected = Vec::new();
    File::open(path)?
        .take(PROTECTED_MAX + 1)
        .read_to_end(&mut protected)?;
    if protected.is_empty() || protected.len() as u64 > PROTECTED_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid machine key size",
        ));
    }
    let seed = dpapi(&mut protected, false)?;
    if seed.len() != SEED_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid machine key seed",
        ));
    }
    Ok(seed)
}

fn create_seed(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("machine key directory unavailable"))?;
    fs::create_dir_all(parent)?;
    let mut seed = Zeroizing::new(random::<SEED_BYTES>()?);
    let protected = dpapi(&mut seed[..], true)?;
    let nonce = u64::from_ne_bytes(random()?);
    let temporary = parent.join(format!("machine-{nonce:016x}.tmp"));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let result = (|| {
        let mut file = file;
        file.write_all(&protected)?;
        file.sync_all()?;
        drop(file);
        let from: Vec<_> = temporary.as_os_str().encode_wide().chain([0]).collect();
        let to: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: both names are terminated and the move does not replace an existing key.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    read_seed(path)
}

fn dpapi(bytes: &mut [u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into().unwrap(),
        pbData: bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: the blobs are valid for the call and DPAPI allocates the returned bytes.
    unsafe {
        let ok = if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let data = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let copy = Zeroizing::new(data.to_vec());
        data.zeroize();
        LocalFree(output.pbData.cast());
        Ok(copy)
    }
}

fn boot_ms() -> io::Result<u64> {
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(
            class: u32,
            data: *mut std::ffi::c_void,
            len: u32,
            written: *mut u32,
        ) -> i32;
    }
    const SYSTEM_TIME_OF_DAY_INFORMATION: u32 = 3;
    const WINDOWS_EPOCH_MS: u64 = 11_644_473_600_000;
    let mut info = [0u64; 6];
    let mut written = 0;
    // SAFETY: the aligned buffer holds the fixed time-of-day information structure.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_TIME_OF_DAY_INFORMATION,
            info.as_mut_ptr().cast(),
            48,
            &mut written,
        )
    };
    if status < 0 || written < 8 {
        return Err(io::Error::other("Windows boot time unavailable"));
    }
    (info[0] / 10_000)
        .checked_sub(WINDOWS_EPOCH_MS)
        .ok_or_else(|| io::Error::other("invalid Windows boot time"))
}
