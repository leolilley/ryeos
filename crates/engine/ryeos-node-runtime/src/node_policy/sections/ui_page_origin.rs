//! Which site a browser request comes from, as the signed
//! `ui_browser_sessions` policy sees it.
//!
//! The `Origin` header is unsigned: any program that is not a browser can send
//! any value. So it is never a request fact and never names a grant. It only
//! tells a browser which pages may read an answer, and it decides one thing
//! the node does on its own: a request that names another site's origin is
//! never admitted by the session cookie and is never answered with
//! `Set-Cookie`. This module is the only reader of what the header means.

use super::ui_browser_sessions::UiBrowserSessionPolicy;

/// How a request's `Origin` header classifies against the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginClass {
    /// The request carried no `Origin` header (a native client, a command
    /// line, a same-origin navigation a browser sends none for).
    Absent,
    /// The origin the node itself sends a browser to.
    Own,
    /// Another site's origin the signed policy lists in `page_origins`.
    Listed,
    /// Any other value, including `null` and a value that does not parse.
    Foreign,
}

impl OriginClass {
    /// Whether the request may ride the session cookie and be answered with
    /// `Set-Cookie`: only a request with no `Origin` or the node's own.
    pub fn admits_session_cookie(self) -> bool {
        matches!(self, Self::Absent | Self::Own)
    }
}

/// `scheme://host[:port]` in one serialisation: scheme and host lower-case and
/// the default port dropped. `None` for anything else: a path, a query,
/// userinfo, a wildcard, an unknown scheme, a bad port, `null`.
pub fn normalize_origin(origin: &str) -> Option<String> {
    let (scheme, authority) = origin.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => "80",
        "https" => "443",
        _ => return None,
    };
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', ' ', '*', '\\', ';', ',', '\'', '"'])
        || authority.chars().any(char::is_control)
    {
        return None;
    }
    let (host, port) = match authority.rfind(':') {
        // An IPv6 literal's colons sit inside brackets.
        Some(at) if !authority[at..].contains(']') => {
            (&authority[..at], Some(&authority[at + 1..]))
        }
        _ => (authority, None),
    };
    if host.is_empty() || host.starts_with(':') {
        return None;
    }
    let port = match port {
        None => None,
        Some(port) => {
            let number: u32 = port.parse().ok().filter(|n| (1..=65535).contains(n))?;
            (number.to_string() != default_port).then(|| number.to_string())
        }
    };
    let host = host.to_ascii_lowercase();
    Some(match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

impl UiBrowserSessionPolicy {
    /// The origin the node itself sends a browser to: the configured public
    /// origin, else the plain-http bind address the launch URL uses. The same
    /// text the launch URL is built from, so `localhost` and `127.0.0.1` are
    /// not treated as one.
    pub fn own_origin(&self, bind: impl std::fmt::Display) -> String {
        match &self.public_origin {
            Some(origin) => origin.clone(),
            None => format!("http://{bind}"),
        }
    }

    /// Classify a request's `Origin` header value (`None` when absent).
    pub fn classify_origin(
        &self,
        bind: impl std::fmt::Display,
        header: Option<&str>,
    ) -> OriginClass {
        let Some(header) = header else {
            return OriginClass::Absent;
        };
        let Some(origin) = normalize_origin(header) else {
            return OriginClass::Foreign;
        };
        if normalize_origin(&self.own_origin(bind)).as_deref() == Some(origin.as_str()) {
            return OriginClass::Own;
        }
        if self
            .page_origins
            .iter()
            .any(|listed| normalize_origin(listed).as_deref() == Some(origin.as_str()))
        {
            return OriginClass::Listed;
        }
        OriginClass::Foreign
    }

    /// The listed origin a header names, in the listed spelling, or `None`.
    pub fn listed_page_origin(&self, header: &str) -> Option<&str> {
        let origin = normalize_origin(header)?;
        self.page_origins
            .iter()
            .find(|listed| normalize_origin(listed).as_deref() == Some(origin.as_str()))
            .map(String::as_str)
    }
}

/// Refuse a `page_origins` entry that is not a bare, canonical origin: the
/// list is written into response headers.
pub(super) fn validate_page_origin(origin: &str) -> anyhow::Result<()> {
    match normalize_origin(origin) {
        Some(canonical) if canonical == origin => Ok(()),
        Some(canonical) => anyhow::bail!(
            "UI browser-session page_origins entry `{origin}` must be written as `{canonical}` \
             (lower-case scheme and host, no default port)"
        ),
        None => anyhow::bail!(
            "UI browser-session page_origins entry `{origin}` must be a bare scheme://host[:port] \
             origin with no path, query, userinfo, wildcard or `null`"
        ),
    }
}

#[cfg(test)]
#[path = "ui_page_origin_tests.rs"]
mod tests;
