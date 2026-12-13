//! The destination records each recognized client family resolves. They are
//! part of the recorded [`ShellRecord`](crate::ShellRecord), so their serde
//! form is a stored format: fields keep their names, types and order.

use serde::{Deserialize, Serialize};

/// The single HTTP(S) request target from `curl`, `wget` and the httpie family.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellEgressFacts {
    pub ok: bool,
    pub scheme: String,
    pub host: String,
    pub port: i64,
    pub method: String,
    pub is_upload: bool,
    pub egress_client_seen: bool,
}

/// The single `scp`, `rsync` or `sftp` remote destination.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellTransferFacts {
    pub ok: bool,
    pub host: String,
    pub port: i64,
    pub is_upload: bool,
    pub transfer_client_seen: bool,
}

/// The single remote endpoint of a connection client, with its forwarded
/// endpoint for a tunnel.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellConnectFacts {
    pub ok: bool,
    pub host: String,
    pub port: i64,
    pub is_remote_exec: bool,
    pub is_tunnel: bool,
    pub forward_host: String,
    pub forward_port: i64,
    pub connect_client_seen: bool,
}

/// One canonical destination across every recognized client family.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellDestinationFacts {
    pub ok: bool,
    pub client_seen: bool,
    pub uri: String,
    pub data_outbound: bool,
}

impl ShellEgressFacts {
    /// The legacy `context.egress` record.
    #[must_use]
    pub fn to_cedar_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("shell facts serialize")
    }
}

impl ShellTransferFacts {
    /// The legacy `context.transfer` record.
    #[must_use]
    pub fn to_cedar_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("shell facts serialize")
    }
}

impl ShellConnectFacts {
    /// The legacy `context.connect` record.
    #[must_use]
    pub fn to_cedar_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("shell facts serialize")
    }
}

impl ShellDestinationFacts {
    /// The legacy `context.destination` record.
    #[must_use]
    pub fn to_cedar_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("shell facts serialize")
    }
}
