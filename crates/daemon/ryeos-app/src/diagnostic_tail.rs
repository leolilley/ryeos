//! The one bound on process diagnostic text an operator-only log or error
//! may carry, and the cut that keeps the end of it.

/// Largest tail of a worker process's diagnostic text, in bytes.
pub const DIAGNOSTIC_TAIL_BYTES: usize = 2_048;

/// The last `DIAGNOSTIC_TAIL_BYTES` bytes of `text`, starting on a character
/// boundary. The end is kept because a failure's cause is at the end.
pub fn tail_of(text: &str) -> &str {
    let mut start = text.len().saturating_sub(DIAGNOSTIC_TAIL_BYTES);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

#[cfg(test)]
mod tests;
