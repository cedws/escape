pub mod acl;
pub mod discover;
pub mod public_ip;
pub mod socks5;
pub mod transport;
pub mod tun;

/// What `escc --version` and `escd --version` print after the program name.
pub const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    ", commit ",
    env!("GIT_COMMIT"),
    ", built at ",
    env!("BUILD_DATE"),
);

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_includes_build_metadata() {
        assert!(VERSION.starts_with(env!("CARGO_PKG_VERSION")));
        assert!(VERSION.contains(env!("GIT_COMMIT")));
        assert!(VERSION.contains(env!("BUILD_DATE")));
    }
}
