//! Who minted a pending browser launch token, read without spending it.
//!
//! A launch URL is opened by a browser that carries no key; the run recorded
//! for the activation belongs to the identity whose key minted the token. The
//! UI layer registers the reader beside its state; the route layer asks it
//! before the single-use token is redeemed.

/// Reads the principal that minted a pending launch token, or `None` for an
/// unknown, spent or expired one. Reading never spends the token.
pub struct LaunchTokenMinterReader {
    read: Box<dyn Fn(&str) -> Option<String> + Send + Sync>,
}

impl LaunchTokenMinterReader {
    pub fn new(read: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        Self {
            read: Box::new(read),
        }
    }

    pub fn minter_of(&self, token: &str) -> Option<String> {
        (self.read)(token)
    }
}
