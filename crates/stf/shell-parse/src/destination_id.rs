/// Canonical, credential-free destination URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationId(String);

impl DestinationId {
    /// Build a network endpoint URI. Default ports are omitted; explicit
    /// non-default ports remain part of the identity.
    pub fn endpoint(scheme: &str, host: &str, port: i64, default_port: Option<i64>) -> Self {
        let scheme = scheme.to_ascii_lowercase();
        let host = host.to_ascii_lowercase();
        if port > 0 && Some(port) != default_port {
            Self(format!("{scheme}://{host}:{port}"))
        } else {
            Self(format!("{scheme}://{host}"))
        }
    }

    /// Build an already-canonical family URI.
    pub(crate) fn canonical(uri: String) -> Self {
        Self(uri)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}
