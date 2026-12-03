//! Whether this process's token can reach an elevated process, read before the administrator
//! prompt is raised: a standard user's prompt is a blocking dialog, or a request for credentials.
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, TokenElevationType,
    TokenElevationTypeDefault as TOKEN_DEFAULT, TokenElevationTypeFull as TOKEN_FULL,
    TokenElevationTypeLimited as TOKEN_LIMITED, TokenLinkedToken, WinBuiltinAdministratorsSid,
    TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const SID_MAX: usize = 68;

pub(super) const NOT_ADMINISTRATOR: &str =
    "Console unavailable: the Windows account is not an administrator";
pub(super) const TOKEN_UNAVAILABLE: &str = "Console unavailable: Windows token inspection failed";

pub(super) enum Eligibility {
    Eligible,
    Standard,
    Unavailable,
}

impl From<io::Result<Facts>> for Eligibility {
    fn from(facts: io::Result<Facts>) -> Self {
        match facts {
            Ok(Facts {
                kind: Kind::Limited,
                linked: true,
                ..
            })
            | Ok(Facts {
                kind: Kind::Default | Kind::Full,
                administrator: true,
                ..
            }) => Self::Eligible,
            Ok(Facts {
                kind: Kind::Default,
                ..
            }) => Self::Standard,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Default,
    Full,
    Limited,
}

impl Kind {
    pub(super) fn from_raw(raw: TOKEN_ELEVATION_TYPE) -> io::Result<Self> {
        match raw {
            TOKEN_DEFAULT => Ok(Self::Default),
            TOKEN_FULL => Ok(Self::Full),
            TOKEN_LIMITED => Ok(Self::Limited),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid token elevation type",
            )),
        }
    }
}

/// The token facts `runas` depends on.
#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    pub kind: Kind,
    /// The Administrators group is enabled in the token (a limited token has it deny-only).
    pub administrator: bool,
    /// The token is half of a split administrator token.
    pub linked: bool,
}

impl Facts {
    pub fn read() -> io::Result<Self> {
        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let kind = Kind::from_raw(information(token.as_raw_handle(), TokenElevationType)?)?;
        let linked = if kind == Kind::Limited {
            let linked: TOKEN_LINKED_TOKEN = information(token.as_raw_handle(), TokenLinkedToken)?;
            if linked.LinkedToken.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing linked token",
                ));
            }
            let linked = unsafe { OwnedHandle::from_raw_handle(linked.LinkedToken) };
            Kind::from_raw(information(linked.as_raw_handle(), TokenElevationType)?)? == Kind::Full
        } else {
            false
        };
        Ok(Self {
            kind,
            administrator: administrator()?,
            linked,
        })
    }
}

fn information<T: Copy>(token: HANDLE, class: i32) -> io::Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    let mut needed = 0;
    // SAFETY: `value` has room for the `size_of::<T>()` bytes the call may write.
    let ok = unsafe {
        GetTokenInformation(
            token,
            class,
            value.as_mut_ptr().cast(),
            std::mem::size_of::<T>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { value.assume_init() })
}

fn administrator() -> io::Result<bool> {
    let mut sid = [0u8; SID_MAX];
    let mut size = SID_MAX as u32;
    // SAFETY: `sid` holds `size` bytes, as large as any SID.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut member = 0;
    if unsafe { CheckTokenMembership(null_mut(), sid.as_mut_ptr().cast(), &mut member) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(member != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(kind: Kind, administrator: bool, linked: bool) -> Facts {
        Facts {
            kind,
            administrator,
            linked,
        }
    }

    #[test]
    fn a_full_administrator_token_may_elevate() {
        assert!(matches!(
            Ok(facts(Kind::Full, true, false)).into(),
            Eligibility::Eligible
        ));
    }

    #[test]
    fn a_limited_administrator_token_may_elevate() {
        assert!(matches!(
            Ok(facts(Kind::Limited, false, true)).into(),
            Eligibility::Eligible
        ));
    }

    #[test]
    fn an_administrator_with_uac_off_may_elevate() {
        assert!(matches!(
            Ok(facts(Kind::Default, true, false)).into(),
            Eligibility::Eligible
        ));
    }

    #[test]
    fn a_standard_token_is_refused_with_the_reason() {
        assert!(matches!(
            Ok(facts(Kind::Default, false, false)).into(),
            Eligibility::Standard
        ));
    }

    #[test]
    fn this_process_reads_its_token() {
        let read = Facts::read().expect("the process token did not read");
        match read.kind {
            Kind::Limited => assert!(read.linked && !read.administrator, "{read:?}"),
            Kind::Full => assert!(read.administrator, "{read:?}"),
            Kind::Default => assert!(!read.linked, "{read:?}"),
        }
    }
}
