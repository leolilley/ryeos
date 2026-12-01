//! The one rule for a bundle name that may be written into a command a person
//! copies, or into a release record.
//!
//! A name is 1 to 128 bytes of lowercase ASCII letters, digits and `-`, and
//! starts with a letter or a digit. Nothing that a shell reads as syntax
//! (quotes, `;`, backticks, `$`, whitespace, newlines) can pass, so a name
//! that passes is safe to draw inside a command line without quoting.

/// Why a name was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid bundle name: 1 to 128 of `a-z`, `0-9` and `-`, starting with a letter or digit")]
pub struct InvalidBundleName;

/// Accept `name` only when it is a plain bundle name.
pub fn validate_bundle_name(name: &str) -> Result<(), InvalidBundleName> {
    let bytes = name.as_bytes();
    let plain = !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
    if plain {
        Ok(())
    } else {
        Err(InvalidBundleName)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_pass_and_shell_syntax_never_does() {
        for name in ["ryeos-ui", "demo", "a1", "9-lives"] {
            assert!(validate_bundle_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "-lead",
            "Upper",
            "with space",
            "quote'",
            "double\"",
            "semi;colon",
            "back`tick`",
            "sub$(id)",
            "new\nline",
            "dots.and",
            "slash/x",
            "under_score",
        ] {
            assert!(validate_bundle_name(name).is_err(), "{name:?}");
        }
        assert!(validate_bundle_name(&"a".repeat(128)).is_ok());
        assert!(validate_bundle_name(&"a".repeat(129)).is_err());
    }
}
