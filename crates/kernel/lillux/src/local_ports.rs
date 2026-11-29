//! The host's local port facts, read without opening a socket.
//!
//! The kernel hands out ports in its ephemeral range to every `bind(:0)` and
//! every outbound connection. A caller that needs a port nothing else on the
//! host will be given by the kernel picks one outside that range.

/// The kernel's ephemeral port range, inclusive: the pool `bind(:0)` and
/// outbound connections draw from.
#[cfg(target_os = "linux")]
pub fn ephemeral_port_range() -> std::io::Result<(u16, u16)> {
    let text = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")?;
    parse_ephemeral_port_range(&text)
}

/// The kernel's ephemeral port range, inclusive. Not read on this platform.
#[cfg(not(target_os = "linux"))]
pub fn ephemeral_port_range() -> std::io::Result<(u16, u16)> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the ephemeral port range is read only on Linux",
    ))
}

/// Parse the two whitespace-separated numbers of `ip_local_port_range`.
pub fn parse_ephemeral_port_range(text: &str) -> std::io::Result<(u16, u16)> {
    let invalid = |detail: &str| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("ip_local_port_range {detail}: {text:?}"),
        )
    };
    let mut fields = text.split_whitespace();
    let low = fields
        .next()
        .ok_or_else(|| invalid("has no low end"))?
        .parse::<u16>()
        .map_err(|_| invalid("has a low end that is not a port"))?;
    let high = fields
        .next()
        .ok_or_else(|| invalid("has no high end"))?
        .parse::<u16>()
        .map_err(|_| invalid("has a high end that is not a port"))?;
    if fields.next().is_some() {
        return Err(invalid("has more than two fields"));
    }
    if low == 0 || low > high {
        return Err(invalid("is not a non-empty range"));
    }
    Ok((low, high))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_range_parses_from_the_kernel_text() {
        assert_eq!(
            parse_ephemeral_port_range("32768\t60999\n").unwrap(),
            (32768, 60999)
        );
    }

    #[test]
    fn a_malformed_range_is_refused() {
        for text in [
            "",
            "32768",
            "60999 32768",
            "0 100",
            "a b",
            "1 2 3",
            "70000 70001",
        ] {
            assert!(parse_ephemeral_port_range(text).is_err(), "{text:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_running_kernel_reports_a_range() {
        let (low, high) = ephemeral_port_range().unwrap();
        assert!(low <= high);
    }
}
