use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{Authorization, Finding, Location};

/// The most addresses one scan may cover.
pub const MAX_ADDRESSES: u32 = 1024;

/// The addresses a network scan may contact.
///
/// Either a private range of at most [`MAX_ADDRESSES`], or one public address.
/// There is no way to build any other, including by editing a project file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NetworkRange {
    first: u32,
    prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidRange {
    #[error("\"{0}\" is not an IPv4 address or range, such as 192.168.1.0/24")]
    Syntax(String),
    #[error("a scan can cover at most {MAX_ADDRESSES} addresses (a /22 range)")]
    TooLarge,
    #[error("public addresses must be scanned one at a time")]
    PublicRange,
    #[error("{0} is reserved and can't be scanned")]
    Reserved(Ipv4Addr),
}

impl NetworkRange {
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.prefix) == self.first
    }

    /// Whether this is a single address on the internet.
    pub fn is_public(&self) -> bool {
        !is_local(Ipv4Addr::from(self.first))
    }

    /// The addresses to scan, leaving out those of the network itself and for
    /// broadcasts, which aren't devices.
    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> + use<> {
        let last = self.first | !mask(self.prefix);
        let devices = if self.prefix < 31 {
            self.first + 1..=last - 1
        } else {
            self.first..=last
        };
        devices.map(Ipv4Addr::from)
    }

    /// How the network is named in [`Finding::asset`].
    pub fn asset(&self) -> String {
        format!("net:{self}")
    }
}

fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

fn is_local(address: Ipv4Addr) -> bool {
    address.is_private() || address.is_loopback()
}

fn is_reserved(address: Ipv4Addr) -> bool {
    let [a, b, ..] = address.octets();
    a == 0
        || a >= 224
        // Includes 169.254.169.254, where cloud servers find their secrets.
        || address.is_link_local()
        || address.is_documentation()
        // Shared by the customers of an internet provider.
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (18..20).contains(&b))
}

impl FromStr for NetworkRange {
    type Err = InvalidRange;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let invalid = || InvalidRange::Syntax(text.to_owned());
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, prefix.parse().map_err(|_| invalid())?),
            None => (text, 32),
        };
        let address: Ipv4Addr = address.parse().map_err(|_| invalid())?;
        if prefix > 32 {
            return Err(invalid());
        }
        if is_reserved(address) {
            return Err(InvalidRange::Reserved(address));
        }
        if prefix < 32 && !is_local(address) {
            return Err(InvalidRange::PublicRange);
        }
        // Every private block is larger than this, so a range that starts in
        // one also ends in it.
        if prefix < 22 {
            return Err(InvalidRange::TooLarge);
        }
        Ok(Self {
            first: u32::from(address) & mask(prefix),
            prefix,
        })
    }
}

impl fmt::Display for NetworkRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let first = Ipv4Addr::from(self.first);
        match self.prefix {
            32 => first.fmt(f),
            prefix => write!(f, "{first}/{prefix}"),
        }
    }
}

impl From<NetworkRange> for String {
    fn from(range: NetworkRange) -> Self {
        range.to_string()
    }
}

impl TryFrom<String> for NetworkRange {
    type Error = InvalidRange;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

/// The certificate a service presented.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub expires_at: DateTime<Utc>,
}

/// An open port and what answered on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub port: u16,
    /// What usually runs on this port, such as `SSH`.
    pub name: String,
    /// What the service said about itself.
    pub banner: Option<String>,
    /// The title of its web page.
    pub title: Option<String>,
    pub certificate: Option<Certificate>,
    /// Whether the page asks for a password or other sign-in.
    pub asks_for_login: bool,
    /// Whether the service said as much as its port is expected to. If not,
    /// only the fact that the port is open can be relied on.
    pub inspected: bool,
}

/// A device that answered, even if only to refuse connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub address: Ipv4Addr,
    pub services: Vec<Service>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// How many addresses were tried.
    pub addresses: usize,
    pub ports: Vec<u16>,
    pub devices: Vec<Device>,
    pub coverage_warnings: Vec<String>,
}

impl NetworkSnapshot {
    pub(crate) fn answered(&self, location: &Location) -> bool {
        let Location::Port { address, port } = location else {
            return false;
        };
        // A device that is switched off says nothing about its ports.
        let device = self
            .devices
            .iter()
            .find(|device| device.address == *address);
        device.is_some_and(|device| {
            self.ports.contains(port)
                && device
                    .services
                    .iter()
                    .find(|service| service.port == *port)
                    .is_none_or(|service| service.inspected)
        })
    }

    pub(crate) fn rechecked(&self, finding: &Finding) -> bool {
        finding.seen_only_where(|location| self.answered(location))
    }
}

/// A network that belongs to the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub range: NetworkRange,
    pub authorization: Authorization,
    pub scan: Option<NetworkSnapshot>,
    /// When each scan that found devices finished, oldest first.
    pub history: Vec<DateTime<Utc>>,
}
