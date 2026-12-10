//! Ce qui dépend du système : réseau actif et son DNS, réglage du DNS du poste,
//! notifications, ouverture d'une page, installation du service. macOS et Linux ; Windows
//! suivra derrière les mêmes fonctions.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};

#[cfg(unix)]
mod tty;
#[cfg(unix)]
pub use tty::read_secret_line;

#[cfg(not(unix))]
pub fn read_secret_line() -> std::io::Result<String> {
    use std::io::{self, IsTerminal};

    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "pipe the token on this platform"));
    }
    let mut line = String::new();
    stdin.read_line(&mut line)?;
    Ok(line)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod dns_journal;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod other;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use other::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NetworkEvent {
    #[default]
    None,
    #[cfg(target_os = "macos")]
    Refresh,
    Wifi,
    Link,
    Wake,
}

#[cfg(target_os = "macos")]
mod network_watch;
#[cfg(target_os = "macos")]
pub use network_watch::NetworkWatch;

#[cfg(not(target_os = "macos"))]
#[derive(Default)]
pub struct NetworkWatch {}

#[cfg(not(target_os = "macos"))]
impl NetworkWatch {
    pub(crate) fn changed(&mut self, _interface: Option<&str>) -> NetworkEvent {
        NetworkEvent::None
    }

    pub(crate) fn wifi_identity(&self, _interface: &str) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(unix)]
pub(crate) fn open_file_limit() -> Option<usize> {
    let mut limits = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: getrlimit fully initializes the pointed-to rlimit on success.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limits.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: getrlimit succeeded.
    let limits = unsafe { limits.assume_init() };
    usize::try_from(limits.rlim_cur).ok()
}

#[cfg(not(unix))]
pub(crate) fn open_file_limit() -> Option<usize> {
    None
}

#[cfg(unix)]
pub(crate) fn process_alive(pid: u32) -> bool {
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    let Ok(pid) = i32::try_from(pid) else { return false };
    if pid == 0 {
        return false;
    }
    // SAFETY: a positive PID and signal zero only query existence and permission.
    (unsafe { kill(pid, 0) == 0 }) || std::io::Error::last_os_error().kind() == std::io::ErrorKind::PermissionDenied
}

#[cfg(not(unix))]
pub(crate) fn process_alive(_pid: u32) -> bool {
    true
}

/// Réseau par lequel sort le poste.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Network {
    pub interface: String,
    pub gateway: String,
    pub dhcp_domain: Option<String>,
    /// DNS annoncés par le réseau (DHCP), jamais le relais lui-même.
    pub dns: Vec<IpAddr>,
    pub scope_id: u32,
    /// Domaine local annoncé par le réseau (DHCP), s'il y en a un.
    pub domains: Vec<String>,
    /// Nom montré à l'utilisateur (« Wi-Fi »), sans adresse.
    pub label: String,
}

impl Network {
    pub fn dns_servers(&self) -> Vec<SocketAddr> {
        self.dns
            .iter()
            .map(|&ip| match ip {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => SocketAddrV6::new(v6, 53, 0, self.scope_id).into(),
                IpAddr::V6(_) | IpAddr::V4(_) => SocketAddr::new(ip, 53),
            })
            .collect()
    }

    /// Identité du réseau pour détecter un changement (le DNS annoncé peut arriver après).
    pub fn key(&self) -> String {
        format!("{} via {}", self.interface, self.gateway)
    }
}
