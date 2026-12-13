//! Structured parse of a WebFetch URL for the Cedar request context.
//!
//! Where policies would otherwise glob the raw URL string
//! (`url like "*…*"`), this exposes the parsed **host**, scheme, and port
//! so a policy can match the host directly. Globbing a raw URL is unsafe:
//! Cedar's `like` wildcard `*` matches `/`, `@`, and `:` too, so
//! `https://trusted.example@evil.com/x.sondera` cannot be distinguished
//! from an internal host by string matching. WHATWG URL parsing isolates
//! the real host (`evil.com` above), making host allow/deny lists sound.
//!
//! Infallible by design: any parse failure (relative/scheme-less URL,
//! malformed input) degrades to `ok: false` with empty fields rather than
//! an error, so building the Cedar context can never abort adjudication.
//! `ok` is the explicit escape-hatch signal — policies should branch on it
//! and treat `ok: false` conservatively.

use url::Url;

/// Structured view of a fetch URL, as the Cedar request context's
/// `UrlParseContext` record.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UrlParse {
    /// Parsed as an absolute URL with a scheme. When false, the other
    /// fields are empty/zero.
    ok: bool,
    /// Lowercased scheme without "://" (e.g. "https", "http", "ftp").
    scheme: String,
    /// Lowercased host with userinfo, port, path, query, and fragment
    /// stripped. Empty when the URL has no host (`data:`/`mailto:`,
    /// relative). IPv6 hosts keep their brackets (e.g. "[::1]").
    host: String,
    /// Effective port: the explicit port if present, else the known
    /// default for the scheme (https=443, http=80, …), else 0 for an
    /// unknown scheme or unparseable URL.
    port: i64,
    /// Explicit port after omitting the scheme default. Cedar still sees the
    /// effective `port` above.
    explicit_port: Option<u16>,
}

impl UrlParse {
    /// Cedar context fragment. Field names/types match `UrlParseContext`
    /// in the schema.
    pub fn to_cedar_json(&self) -> serde_json::Value {
        serde_json::json!({
            "ok": self.ok,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
        })
    }

    /// True when the input parsed as an absolute URL with a scheme.
    pub fn ok(&self) -> bool {
        self.ok
    }

    /// Lowercased scheme without "://" (e.g. "https"); empty when `!ok`.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Lowercased host (userinfo/port/path stripped); empty when none.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Effective port (explicit or scheme default); 0 when unknown.
    pub fn port(&self) -> i64 {
        self.port
    }

    /// True when the input explicitly spelled `:0`.
    pub fn has_explicit_zero_port(&self) -> bool {
        self.explicit_port == Some(0)
    }

    /// Explicit non-default port, as spelled in the parsed endpoint.
    pub fn explicit_port(&self) -> Option<u16> {
        self.explicit_port
    }
}

/// Parse `url` into a [`UrlParse`]. Infallible: on any parse failure
/// returns `ok: false` with empty fields rather than an error.
pub fn parse_url(url: &str) -> UrlParse {
    let Ok(parsed) = Url::parse(url) else {
        return UrlParse::default();
    };

    // url::Url already lowercases the scheme, and the host for special
    // schemes (http/https/ws/wss/ftp). Lowercase the host defensively so
    // non-special schemes match consistently — hostnames are
    // case-insensitive, so this never changes meaning.
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .unwrap_or_default();
    let port = parsed.port_or_known_default().map_or(0, i64::from);
    let explicit_port = parsed.port();

    UrlParse {
        ok: true,
        scheme: parsed.scheme().to_string(),
        host,
        port,
        explicit_port,
    }
}

#[cfg(test)]
mod tests {
    use super::parse_url;

    #[test]
    fn internal_host_with_default_port() {
        let r = parse_url("https://email.sondera");
        assert!(r.ok);
        assert_eq!(r.scheme, "https");
        assert_eq!(r.host, "email.sondera");
        assert_eq!(r.port, 443);
    }

    #[test]
    fn host_isolated_from_path_query_fragment() {
        let r = parse_url("https://github.sondera/owner/repo?ref=main#frag");
        assert!(r.ok);
        assert_eq!(r.host, "github.sondera");
    }

    #[test]
    fn explicit_port_and_scheme() {
        let r = parse_url("http://email.sondera:8080/inbox");
        assert!(r.ok);
        assert_eq!(r.scheme, "http");
        assert_eq!(r.host, "email.sondera");
        assert_eq!(r.port, 8080);
    }

    #[test]
    fn explicit_zero_port_is_distinguished_without_changing_cedar_shape() {
        let r = parse_url("ssh://email.sondera:0/");
        assert!(r.ok);
        assert_eq!(r.port, 0);
        assert!(r.has_explicit_zero_port());
        assert_eq!(
            r.to_cedar_json(),
            serde_json::json!({
                "ok": true,
                "scheme": "ssh",
                "host": "email.sondera",
                "port": 0,
            })
        );

        let unknown_default = parse_url("custom://email.sondera/");
        assert_eq!(unknown_default.port, 0);
        assert!(!unknown_default.has_explicit_zero_port());
    }

    #[test]
    fn userinfo_does_not_spoof_host() {
        // The whole reason for structured parsing: a string-glob allowlist
        // of `*.sondera` would wrongly accept this; the real host is evil.com.
        let r = parse_url("https://email.sondera@evil.com/path");
        assert!(r.ok);
        assert_eq!(r.host, "evil.com");
    }

    #[test]
    fn path_injection_does_not_change_host() {
        let r = parse_url("https://google.com/x.sondera");
        assert!(r.ok);
        assert_eq!(r.host, "google.com");
    }

    #[test]
    fn ip_literal_host() {
        let r = parse_url("https://1.2.3.4/p.sondera");
        assert!(r.ok);
        assert_eq!(r.host, "1.2.3.4");
    }

    #[test]
    fn ipv6_host_keeps_brackets() {
        let r = parse_url("https://[::1]:8443/");
        assert!(r.ok);
        assert_eq!(r.host, "[::1]");
        assert_eq!(r.port, 8443);
    }

    #[test]
    fn scheme_and_host_are_lowercased() {
        let r = parse_url("HTTPS://Email.SONDERA/X");
        assert!(r.ok);
        assert_eq!(r.scheme, "https");
        assert_eq!(r.host, "email.sondera");
    }

    #[test]
    fn scheme_less_url_is_not_ok() {
        let r = parse_url("email.sondera/inbox");
        assert!(!r.ok);
        assert_eq!(r.host, "");
        assert_eq!(r.port, 0);
    }

    #[test]
    fn garbage_is_not_ok() {
        let r = parse_url("not a url at all");
        assert!(!r.ok);
        assert_eq!(r.scheme, "");
        assert_eq!(r.host, "");
    }

    #[test]
    fn hostless_scheme_parses_ok_with_empty_host() {
        // `data:`/`mailto:` parse fine but have no host; a host allowlist
        // rule will correctly not match (empty host).
        let r = parse_url("data:text/plain,hello");
        assert!(r.ok);
        assert_eq!(r.host, "");
    }
}
