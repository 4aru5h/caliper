use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// A kind of DNS record that Caliper looks up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordKind {
    Txt,
    Mx,
    Ns,
    Caa,
    Ds,
    /// An IPv4 address. Asked only for lookalike domains and for where
    /// subdomains point.
    A,
    /// An alias to another name.
    Cname,
}

impl RecordKind {
    const ALL: [Self; 7] = [
        Self::Txt,
        Self::Mx,
        Self::Ns,
        Self::Caa,
        Self::Ds,
        Self::A,
        Self::Cname,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Txt => "TXT",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Caa => "CAA",
            Self::Ds => "DS",
            Self::A => "A",
            Self::Cname => "CNAME",
        }
    }
}

impl fmt::Display for RecordKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Where a finding was seen.
///
/// Saved as a URI: a web address, `dns:example.com?type=TXT` (RFC 4501) or
/// `tcp://192.168.1.5:445`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Location {
    Web(Url),
    Dns { name: String, kind: RecordKind },
    Port { address: Ipv4Addr, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("\"{0}\" is not a web address, DNS record or port")]
pub struct InvalidLocation(String);

impl Location {
    pub fn web(&self) -> Option<&Url> {
        match self {
            Self::Web(url) => Some(url),
            _ => None,
        }
    }

    /// The location in words, for reports and the app.
    pub fn describe(&self) -> String {
        match self {
            Self::Web(url) => url.to_string(),
            Self::Dns { name, kind } => format!("{kind} record of {name}"),
            Self::Port { address, port } => format!("{address} port {port}"),
        }
    }
}

impl From<Url> for Location {
    fn from(url: Url) -> Self {
        Self::Web(url)
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Web(url) => url.fmt(f),
            Self::Dns { name, kind } => write!(f, "dns:{name}?type={kind}"),
            Self::Port { address, port } => write!(f, "tcp://{address}:{port}"),
        }
    }
}

impl From<Location> for String {
    fn from(location: Location) -> Self {
        location.to_string()
    }
}

impl TryFrom<String> for Location {
    type Error = InvalidLocation;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl FromStr for Location {
    type Err = InvalidLocation;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidLocation(text.to_owned());
        if let Some(record) = text.strip_prefix("dns:") {
            let (name, kind) = record.split_once("?type=").ok_or_else(invalid)?;
            let kind = RecordKind::ALL
                .into_iter()
                .find(|known| known.name() == kind)
                .ok_or_else(invalid)?;
            return Ok(Self::Dns {
                name: name.to_owned(),
                kind,
            });
        }
        if let Some(socket) = text.strip_prefix("tcp://") {
            let (address, port) = socket.split_once(':').ok_or_else(invalid)?;
            return Ok(Self::Port {
                address: address.parse().map_err(|_| invalid())?,
                port: port.parse().map_err(|_| invalid())?,
            });
        }
        Url::parse(text).map(Self::Web).map_err(|_| invalid())
    }
}
