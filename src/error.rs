//! Error handling module

use std::fmt;

/// Represents the different error types that can occur during DNS resolution.
/// Each variant carries a descriptive string and maps to a specific exit code.
#[derive(Debug, PartialEq)]
pub enum ResolveError {
    /// The provided domain name has invalid syntax. Exit code: 1.
    /// The string contains the pre-formatted detail: `invalid domain name '<domain>' — <reason>`
    InvalidDomain(String),
    /// A network-level error occurred (timeout, connection refused, etc.). Exit code: 2.
    /// The string contains the pre-formatted detail: `network error resolving '<domain>' — <details>`
    NetworkError(String),
    /// The DNS server returned an error response (SERVFAIL, NXDOMAIN, etc.). Exit code: 3.
    /// The string contains the pre-formatted detail: `DNS server error for '<domain>' — <response_code>`
    DnsServerError(String),
    /// CNAME chain exceeded depth limit or contains a cycle. Exit code: 4.
    /// The string contains the pre-formatted detail: `CNAME chain error for '<domain>' — <details>`
    CnameChainError(String),
    /// An unrecoverable internal error (task panic, resolver init failure). Exit code: 6.
    /// The string contains the pre-formatted detail: `internal error: <details>`
    InternalError(String),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain(detail) => write!(f, "{detail}"),
            Self::NetworkError(detail) => write!(f, "{detail}"),
            Self::DnsServerError(detail) => write!(f, "{detail}"),
            Self::CnameChainError(detail) => write!(f, "{detail}"),
            Self::InternalError(detail) => write!(f, "{detail}"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// Exit code for batch mode when failures span multiple error types.
pub const EXIT_MULTIPLE_ERRORS: i32 = 5;

/// Maps a `ResolveError` to a human-readable stderr message and an exit code.
///
/// Returns a tuple of `(error_message, exit_code)` where the message uses the
/// `Error: ` prefix format specified in the design document.
pub fn handle_error(err: &ResolveError) -> (String, i32) {
    let code = match err {
        ResolveError::InvalidDomain(_) => 1,
        ResolveError::NetworkError(_) => 2,
        ResolveError::DnsServerError(_) => 3,
        ResolveError::CnameChainError(_) => 4,
        ResolveError::InternalError(_) => 6,
    };
    (format!("Error: {err}"), code)
}

impl ResolveError {
    /// Returns `true` if this error is transient and eligible for retry.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::NetworkError(_))
    }

    /// Creates an `InvalidDomain` error with the standard message format.
    pub fn invalid_domain(domain: &str, reason: &str) -> Self {
        Self::InvalidDomain(format!("invalid domain name '{domain}' — {reason}"))
    }

    /// Creates a `NetworkError` with the standard message format.
    pub fn network_error(domain: &str, details: &str) -> Self {
        Self::NetworkError(format!("network error resolving '{domain}' — {details}"))
    }

    /// Creates a `DnsServerError` with the standard message format.
    pub fn dns_server_error(domain: &str, response_code: &str) -> Self {
        Self::DnsServerError(format!("DNS server error for '{domain}' — {response_code}"))
    }

    /// Creates a `CnameChainError` with the standard message format.
    pub fn cname_chain_error(domain: &str, details: &str) -> Self {
        Self::CnameChainError(format!("CNAME chain error for '{domain}' — {details}"))
    }

    /// Creates an `InternalError` with the standard message format.
    pub fn internal_error(details: &str) -> Self {
        Self::InternalError(format!("internal error: {details}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Validates: Requirement 6.1
    /// Justification: Confirms that an invalid domain error maps to exit code 1
    /// and produces a message prefixed with "Error: ". Without this test, a
    /// regression could silently return the wrong exit code for bad domain input,
    /// breaking callers that rely on exit-code semantics.
    #[test]
    fn test_invalid_domain_exit_code_and_prefix() {
        let err = ResolveError::InvalidDomain("invalid domain name 'bad!' — illegal characters".into());
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 1);
        assert!(msg.starts_with("Error: "), "message should start with 'Error: ', got: {msg}");
    }

    /// Validates: Requirement 6.2
    /// Justification: Confirms that a network error maps to exit code 2 and
    /// produces a message prefixed with "Error: ". Missing this test would leave
    /// the network-error exit path unverified, risking incorrect exit codes for
    /// transient failures like timeouts or connection refusals.
    #[test]
    fn test_network_error_exit_code_and_prefix() {
        let err = ResolveError::NetworkError("network error resolving 'example.com' — timeout".into());
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 2);
        assert!(msg.starts_with("Error: "), "message should start with 'Error: ', got: {msg}");
    }

    /// Validates: Requirement 6.3
    /// Justification: Confirms that a DNS server error maps to exit code 3 and
    /// produces a message prefixed with "Error: ". Without this test, SERVFAIL
    /// or NXDOMAIN responses could be reported with the wrong exit code,
    /// misleading automated callers.
    #[test]
    fn test_dns_server_error_exit_code_and_prefix() {
        let err = ResolveError::DnsServerError("DNS server error for 'example.com' — SERVFAIL".into());
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 3);
        assert!(msg.starts_with("Error: "), "message should start with 'Error: ', got: {msg}");
    }

    /// Validates: Requirement 6.4
    /// Justification: Confirms that a CNAME chain error maps to exit code 4 and
    /// produces a message prefixed with "Error: ". Removing this test would leave
    /// the CNAME-cycle/depth-exceeded error path unverified, risking silent
    /// misclassification of chain errors.
    #[test]
    fn test_cname_chain_error_exit_code_and_prefix() {
        let err = ResolveError::CnameChainError("CNAME chain error for 'loop.example.com' — cycle detected".into());
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 4);
        assert!(msg.starts_with("Error: "), "message should start with 'Error: ', got: {msg}");
    }

    /// Validates: Requirement 6.1
    /// Justification: Verifies the `invalid_domain` convenience constructor
    /// produces the expected message format so callers don't need to manually
    /// assemble error strings. A regression here would cause inconsistent error
    /// messages across the codebase.
    #[test]
    fn test_invalid_domain_constructor() {
        let err = ResolveError::invalid_domain("bad!", "illegal characters");
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 1);
        assert_eq!(msg, "Error: invalid domain name 'bad!' — illegal characters");
    }

    /// Validates: Requirement 6.2
    /// Justification: Verifies the `network_error` convenience constructor
    /// produces the expected message format, ensuring consistent error reporting
    /// for network failures.
    #[test]
    fn test_network_error_constructor() {
        let err = ResolveError::network_error("example.com", "connection refused");
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 2);
        assert_eq!(msg, "Error: network error resolving 'example.com' — connection refused");
    }

    /// Validates: Requirement 6.3
    /// Justification: Verifies the `dns_server_error` convenience constructor
    /// produces the expected message format, ensuring consistent error reporting
    /// for DNS server failures like SERVFAIL or NXDOMAIN.
    #[test]
    fn test_dns_server_error_constructor() {
        let err = ResolveError::dns_server_error("example.com", "NXDOMAIN");
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 3);
        assert_eq!(msg, "Error: DNS server error for 'example.com' — NXDOMAIN");
    }

    /// Validates: Requirement 6.4
    /// Justification: Verifies the `cname_chain_error` convenience constructor
    /// produces the expected message format, ensuring consistent error reporting
    /// for CNAME chain depth or cycle issues.
    #[test]
    fn test_cname_chain_error_constructor() {
        let err = ResolveError::cname_chain_error("loop.example.com", "depth exceeded");
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 4);
        assert_eq!(msg, "Error: CNAME chain error for 'loop.example.com' — depth exceeded");
    }

    /// Validates: Requirements 1.1, 1.3, 1.4
    /// Justification: Confirms that an internal error maps to exit code 6 and
    /// produces a message prefixed with "Error: ". Without this test, a
    /// regression could silently map internal failures to the wrong exit code.
    #[test]
    fn test_internal_error_exit_code_and_prefix() {
        let err = ResolveError::InternalError("internal error: task panicked".into());
        let (msg, code) = handle_error(&err);
        assert_eq!(code, 6);
        assert!(msg.starts_with("Error: "), "message should start with 'Error: ', got: {msg}");
    }

    /// Validates: Requirements 1.4, 1.5
    /// Justification: Verifies the `internal_error` convenience constructor
    /// produces the expected message format and maps to exit code 6, ensuring
    /// consistent error reporting for task panics and resolver init failures.
    #[test]
    fn test_internal_error_constructor() {
        let err = ResolveError::internal_error("task panicked");
        assert_eq!(err, ResolveError::InternalError("internal error: task panicked".into()));
        assert_eq!(format!("{err}"), "internal error: task panicked");
        let (_, code) = handle_error(&err);
        assert_eq!(code, 6);
    }

    // ── is_transient unit tests (Task 1.3) ──────────────────────────────

    /// Validates: Requirements 3.1
    /// Justification: NetworkError is the only transient variant; confirming
    /// `is_transient()` returns true prevents retry logic from skipping
    /// retryable failures.
    #[test]
    fn test_is_transient_network_error() {
        let err = ResolveError::NetworkError("timeout".into());
        assert!(err.is_transient());
    }

    /// Validates: Requirements 3.2
    /// Justification: DnsServerError is non-transient; confirming false
    /// prevents wasted retries on authoritative failures like NXDOMAIN.
    #[test]
    fn test_is_transient_dns_server_error() {
        let err = ResolveError::DnsServerError("SERVFAIL".into());
        assert!(!err.is_transient());
    }

    /// Validates: Requirements 3.3
    /// Justification: InvalidDomain is non-transient; confirming false
    /// prevents retries on malformed input that will never succeed.
    #[test]
    fn test_is_transient_invalid_domain() {
        let err = ResolveError::InvalidDomain("bad!".into());
        assert!(!err.is_transient());
    }

    /// Validates: Requirements 3.4
    /// Justification: CnameChainError is non-transient; confirming false
    /// prevents retries on structural chain issues.
    #[test]
    fn test_is_transient_cname_chain_error() {
        let err = ResolveError::CnameChainError("cycle detected".into());
        assert!(!err.is_transient());
    }

    /// Validates: Requirements 3.5
    /// Justification: InternalError is non-transient; confirming false
    /// prevents retries on unrecoverable internal faults.
    #[test]
    fn test_is_transient_internal_error() {
        let err = ResolveError::InternalError("task panicked".into());
        assert!(!err.is_transient());
    }

    // ── Property test for transient classification (Task 1.2) ───────────

    mod prop_transient {
        use super::*;

        use proptest::prelude::*;

        /// Generates an arbitrary `ResolveError` variant with random string content.
        fn arb_resolve_error() -> impl Strategy<Value = ResolveError> {
            let content = ".*";
            prop_oneof![
                content.prop_map(ResolveError::NetworkError),
                content.prop_map(ResolveError::DnsServerError),
                content.prop_map(ResolveError::InvalidDomain),
                content.prop_map(ResolveError::CnameChainError),
                content.prop_map(ResolveError::InternalError),
            ]
        }

        proptest! {
            /// Feature: dns-retry, Property 2: Transient error classification
            ///
            /// Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5
            #[test]
            fn transient_iff_network_error(err in arb_resolve_error()) {
                let expected = matches!(err, ResolveError::NetworkError(_));
                prop_assert_eq!(err.is_transient(), expected);
            }
        }
    }
}
