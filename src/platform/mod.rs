//! Ce qui dépend du système : réseau actif et son DNS, réglage du DNS du poste,
//! notifications, ouverture d'une page, installation du service. macOS et Linux ; Windows
//! suivra derrière les mêmes fonctions.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};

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

/// Réseau par lequel sort le poste.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Network {
    pub interface: String,
    pub gateway: String,
    /// DNS annoncés par le réseau (DHCP), jamais le relais lui-même.
    pub dns: Vec<IpAddr>,
    pub scope_id: u32,
    /// Domaine local annoncé par le réseau (DHCP), s'il y en a un.
    pub domain: Option<String>,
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
