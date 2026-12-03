//! Test-only connection overrides, compiled only with the `e2e` feature in a debug build. The
//! friend link and the agent adapter both read them.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use rustls::pki_types::{pem::PemObject, CertificateDer};

const ROOT: &str = "DT_E2E_ROOT";
const ADDR: &str = "DT_E2E_ADDR";
const KEY_DIR: &str = "DT_E2E_KEY_DIR";
const LOOPBACK: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

pub(crate) struct Overrides {
    pub root: Option<CertificateDer<'static>>,
    pub address: Option<SocketAddr>,
}

impl Overrides {
    pub(crate) fn from_env() -> Result<Self, String> {
        let address = match std::env::var_os(ADDR) {
            Some(value) => Some(
                value
                    .into_string()
                    .map_err(|_| format!("{ADDR} is not text"))?,
            ),
            None => None,
        };
        Self::parse(std::env::var_os(ROOT).map(PathBuf::from), address)
    }

    // The address stays on this PC: only 127.0.0.1 and ::1 are accepted.
    pub(super) fn parse(root: Option<PathBuf>, address: Option<String>) -> Result<Self, String> {
        let root = root
            .map(|path| {
                CertificateDer::from_pem_file(&path)
                    .map_err(|error| format!("{ROOT} {}: {error}", path.display()))
            })
            .transpose()?;
        let address = address
            .map(|text| match text.parse::<SocketAddr>() {
                Ok(address) if LOOPBACK.contains(&address.ip()) => Ok(address),
                _ => Err(format!("{ADDR} must be 127.0.0.1 or ::1 with a port")),
            })
            .transpose()?;
        Ok(Self { root, address })
    }
}

pub(super) fn key_dir() -> Option<PathBuf> {
    std::env::var_os(KEY_DIR).map(PathBuf::from)
}
