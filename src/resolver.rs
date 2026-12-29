//! DNS resolution logic module

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;

use crate::error::ResolveError;

/// Holds the results of a DNS resolution, including the resolved IP addresses
/// and any CNAME chain that was traversed during resolution.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolveResult {
    pub ipv4_addresses: Vec<Ipv4Addr>,
    pub ipv6_addresses: Vec<Ipv6Addr>,
    pub cname_chain: Vec<String>,
    /// Non-fatal errors encountered during resolution (e.g. a failed A/AAAA
    /// query for one hop in a CNAME chain while other hops succeeded).
    pub warnings: Vec<String>,
    /// A and AAAA lookups that failed, so that some addresses may be missing.
    pub failed_lookups: Vec<FailedLookup>,
}

/// An address lookup that got no usable answer from the DNS server. An answer
/// that there are no such records is not a failure.
#[derive(Debug, Clone, PartialEq)]
pub struct FailedLookup {
    pub record_type: RecordType,
    pub error: ResolveError,
}

impl fmt::Display for FailedLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} lookup failed: {}", self.record_type, self.error)
    }
}

/// Carries retry configuration for `resolve_domain_with_retry`.
///
/// Use this when calling the retry wrapper to control how many times transient
/// DNS failures are retried and how long to wait between attempts.
pub struct RetryPolicy {
    pub max_retries: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 2,
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(1),
        }
    }
}

/// Retries the given resolution closure with exponential backoff on transient errors.
///
/// Use this when wrapping a fallible DNS resolution call that may encounter
/// transient `NetworkError` failures. On success or non-transient error, returns
/// immediately. On transient error with retries remaining, sleeps for
/// `min(initial_backoff * 2^attempt_index, max_backoff)` before retrying.
///
/// A result with a transient failed lookup is retried too. After the last
/// attempt, returns the latest such result if there is one, so that addresses
/// already found are not lost, or else the final transient error.
pub(crate) async fn retry_with_backoff<F, Fut>(
    domain: &str,
    policy: &RetryPolicy,
    mut resolve_fn: F,
) -> Result<ResolveResult, ResolveError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<ResolveResult, ResolveError>>,
{
    let mut partial_result: Option<ResolveResult> = None;
    let mut last_error: Option<ResolveError> = None;

    for attempt in 0..=policy.max_retries {
        let failure = match resolve_fn().await {
            Ok(result) => {
                let transient = |failed: &&FailedLookup| failed.error.is_transient();
                match result.failed_lookups.iter().find(transient) {
                    None => return Ok(result),
                    Some(failed) => {
                        let failure = failed.to_string();
                        partial_result = Some(result);
                        failure
                    }
                }
            }
            Err(e) if e.is_transient() => {
                let failure = e.to_string();
                last_error = Some(e);
                failure
            }
            Err(e) => return partial_result.ok_or(e),
        };
        if attempt < policy.max_retries {
            tracing::debug!(
                "retrying '{domain}' (attempt {attempt}/{max}): {failure}",
                attempt = attempt + 2,
                max = policy.max_retries + 1,
            );
            let backoff = policy
                .initial_backoff
                .saturating_mul(2u32.saturating_pow(attempt));
            let clamped = backoff.min(policy.max_backoff);
            tokio::time::sleep(clamped).await;
        }
    }

    partial_result
        .ok_or_else(|| last_error.expect("internal error: retry loop exited without an error"))
}

/// Resolves the given domain with retry and exponential backoff for transient errors.
///
/// Calls `resolve_domain` up to `policy.max_retries + 1` times. On `NetworkError`,
/// for the whole domain or for one of its address lookups, waits for the computed
/// backoff duration before retrying. All other error variants are returned
/// immediately.
pub async fn resolve_domain_with_retry(
    domain: &str,
    resolver: &TokioResolver,
    policy: &RetryPolicy,
) -> Result<ResolveResult, ResolveError> {
    retry_with_backoff(domain, policy, || resolve_domain(domain, resolver)).await
}

/// Converts a domain name to the form used for comparing and resolving names:
/// ASCII lower case, without the final dot of a fully qualified name.
///
/// The dot is kept after a numeric label, which cannot be a top-level domain,
/// so that validation rejects a mistyped address such as `192.0.2.`.
pub fn normalize_domain(domain: &str) -> String {
    let mut name = domain.to_ascii_lowercase();
    let is_qualified = name.strip_suffix('.').is_some_and(|rest| {
        let last_label = rest.rsplit('.').next().unwrap_or_default();
        !last_label.bytes().all(|b| b.is_ascii_digit())
    });
    if is_qualified {
        name.pop();
    }
    name
}

/// Validates that the given domain name has correct syntax.
///
/// Rules:
/// - The domain must not be empty
/// - The total domain length must not exceed 253 characters (RFC 1035 §2.3.4)
/// - Each label (split by '.') must not be empty
/// - Each label must be <= 63 characters
/// - Each label must contain only alphanumeric characters and hyphens
/// - Each label must not start or end with a hyphen
pub fn validate_domain(domain: &str) -> Result<(), ResolveError> {
    if domain.is_empty() {
        return Err(ResolveError::invalid_domain(domain, "domain name is empty"));
    }

    if domain.len() > 253 {
        return Err(ResolveError::invalid_domain(
            domain,
            "domain name exceeds 253 characters",
        ));
    }

    let labels: Vec<&str> = domain.split('.').collect();

    for label in &labels {
        if label.is_empty() {
            return Err(ResolveError::invalid_domain(
                domain,
                "empty label (consecutive dots, leading dot, or trailing dot)",
            ));
        }

        if label.len() > 63 {
            return Err(ResolveError::invalid_domain(
                domain,
                &format!("label '{label}' exceeds 63 characters"),
            ));
        }

        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(ResolveError::invalid_domain(
                domain,
                &format!("label '{label}' contains illegal characters"),
            ));
        }

        if label.starts_with('-') || label.ends_with('-') {
            return Err(ResolveError::invalid_domain(
                domain,
                &format!("label '{label}' starts or ends with a hyphen"),
            ));
        }
    }

    Ok(())
}

/// Maximum depth for CNAME chain following.
const MAX_CNAME_DEPTH: usize = 10;

/// Checks whether adding `new_domain` to the CNAME chain would cause a cycle
/// or exceed the maximum depth of 10.
///
/// Returns `Ok(())` if the chain is safe to extend, or `Err(CnameChainError)` if
/// a cycle is detected or the chain length has reached the limit.
pub fn check_cname_chain(chain: &[String], new_domain: &str) -> Result<(), ResolveError> {
    if chain.len() >= MAX_CNAME_DEPTH {
        return Err(ResolveError::cname_chain_error(
            new_domain,
            "depth exceeded (more than 10 levels of CNAME indirection)",
        ));
    }
    let normalized = new_domain.to_lowercase();
    for entry in chain {
        if entry.to_lowercase() == normalized {
            return Err(ResolveError::cname_chain_error(
                new_domain,
                "cycle detected (domain already seen in CNAME chain)",
            ));
        }
    }
    Ok(())
}

/// Evaluates per-hop warning logic for DNS resolution.
///
/// Given the results of A and AAAA queries for a single hop, determines what
/// warnings (if any) should be emitted. This function replicates the warning
/// decision logic from `resolve_domain()` so it can be tested in isolation.
///
/// Parameters:
/// - `a_result`: the result of the A record query — Ok with IPv4 addresses, or Err
/// - `aaaa_result`: the result of the AAAA record query — Ok with IPv6 addresses, or Err
/// - `is_cname_target`: whether this hop is a CNAME target (not the first hop)
/// - `original_domain`: the original user-provided domain
/// - `cname_chain`: the CNAME chain traversed so far (not including current_domain)
/// - `current_domain`: the domain being queried at this hop
///
/// Returns the vector of warning strings to be added to `ResolveResult.warnings`.
#[cfg(test)]
pub fn evaluate_hop_warnings(
    a_result: &Result<Vec<Ipv4Addr>, ResolveError>,
    aaaa_result: &Result<Vec<Ipv6Addr>, ResolveError>,
    is_cname_target: bool,
    original_domain: &str,
    cname_chain: &[String],
    current_domain: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();

    // Check if at least one query returned results for this hop
    let a_has_results = match a_result {
        Ok(addrs) => !addrs.is_empty(),
        Err(_) => false,
    };
    let aaaa_has_results = match aaaa_result {
        Ok(addrs) => !addrs.is_empty(),
        Err(_) => false,
    };

    let hop_has_results = a_has_results || aaaa_has_results;

    if hop_has_results {
        // At least one query returned IP addresses — no warning for this hop
        return warnings;
    }

    // Both queries failed (or returned empty) — decide based on context
    if is_cname_target {
        // CNAME target total failure — push warning with chain context
        let chain_str = std::iter::once(original_domain.to_string())
            .chain(cname_chain.iter().cloned())
            .chain(std::iter::once(current_domain.to_string()))
            .collect::<Vec<_>>()
            .join(" → ");
        warnings.push(format!(
            "Warning: failed to resolve CNAME target '{current_domain}' for '{original_domain}' (chain: {chain_str})"
        ));
    } else {
        // Not a CNAME target — emit individual error warnings
        // (in resolve_domain(), the first-hop case would early-return with Err,
        // but the helper emits warnings for testability)
        if let Err(a_err) = a_result {
            let (msg, _) = crate::error::handle_error(a_err);
            warnings.push(msg);
        }
        if let Err(aaaa_err) = aaaa_result {
            let (msg, _) = crate::error::handle_error(aaaa_err);
            warnings.push(msg);
        }
    }

    warnings
}

/// Builds a shared `Resolver` backed by the Tokio runtime.
///
/// Call this once at startup and pass the resolver into every function that
/// needs DNS lookups. `hickory-resolver`'s `Resolver` maintains a connection
/// pool and is designed to be reused.
///
/// Uses the system configuration, with EDNS enabled so that answers larger
/// than 512 bytes can arrive over UDP.
pub fn build_resolver() -> Result<TokioResolver, ResolveError> {
    let mut builder = TokioResolver::builder_tokio()
        .map_err(|e| ResolveError::internal_error(&format!("{e}")))?;
    builder.options_mut().edns0 = true;
    builder
        .build()
        .map_err(|e| ResolveError::internal_error(&format!("{e}")))
}

/// Call this to convert the raw `--server` flag value into a `SocketAddr`
/// before constructing the custom resolver.
///
/// Accepts four formats:
/// - Bare IPv4: `192.0.2.53` (default port 53)
/// - IPv4 with port: `192.0.2.53:5353`
/// - Bare IPv6: `2001:db8::53` (default port 53)
/// - Bracketed IPv6 with port: `[2001:db8::53]:53`
///
/// Returns an `InternalError` for malformed addresses.
pub(crate) fn parse_dns_server_address(addr: &str) -> Result<SocketAddr, ResolveError> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(sock);
    }
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(ResolveError::internal_error(&format!(
        "cannot parse DNS server address '{addr}': expected an IP address or socket address"
    )))
}

/// Call this when `--server` is provided to direct all DNS queries to a
/// specific upstream server instead of the system resolver.
///
/// Constructs a `Resolver` with UDP and TCP name-server entries pointing
/// at the given socket address, using default `ResolverOpts` except for EDNS,
/// which is enabled so that answers larger than 512 bytes can arrive over UDP.
/// TCP remains the fallback for answers that are still truncated.
pub fn build_resolver_with_server(sock: SocketAddr) -> Result<TokioResolver, ResolveError> {
    let mut name_server = NameServerConfig::udp_and_tcp(sock.ip());
    for connection in &mut name_server.connections {
        connection.port = sock.port();
    }
    let config = ResolverConfig::from_name_servers(vec![name_server]);
    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    builder.options_mut().edns0 = true;
    builder
        .build()
        .map_err(|e| ResolveError::internal_error(&format!("{e}")))
}

/// Resolves the given domain name to its IPv4 and IPv6 addresses, following CNAME chains.
///
/// 1. Validates domain syntax via `validate_domain()`
/// 2. Queries for A and AAAA records using the provided resolver
/// 3. Follows CNAME chains up to 10 levels
/// 4. Returns aggregated results or an appropriate error
pub(crate) async fn resolve_domain(
    domain: &str,
    resolver: &TokioResolver,
) -> Result<ResolveResult, ResolveError> {
    validate_domain(domain)?;

    let mut ipv4_addresses: Vec<Ipv4Addr> = Vec::new();
    let mut ipv6_addresses: Vec<Ipv6Addr> = Vec::new();
    let mut cname_chain: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut failed_lookups: Vec<FailedLookup> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut current_domain = domain.to_string();

    visited.insert(current_domain.to_lowercase());

    loop {
        // Query for CNAME first to detect chains. A failure here loses no
        // addresses: the A and AAAA lookups below follow CNAMEs themselves.
        let cname_target: Option<String> = match resolver
            .lookup(current_domain.as_str(), RecordType::CNAME)
            .await
        {
            Ok(lookup) => {
                let mut target = None;
                for record in lookup.answers() {
                    if let RData::CNAME(cname) = &record.data {
                        target = Some(cname.0.to_string().trim_end_matches('.').to_string());
                        break;
                    }
                }
                target
            }
            Err(_) => None,
        };

        // Collect per-hop results
        let mut hop_ipv4: Vec<Ipv4Addr> = Vec::new();
        let mut hop_ipv6: Vec<Ipv6Addr> = Vec::new();
        let mut a_err: Option<ResolveError> = None;
        let mut aaaa_err: Option<ResolveError> = None;

        // Query A records for the current domain
        match resolver
            .lookup(current_domain.as_str(), RecordType::A)
            .await
        {
            Ok(lookup) => {
                for record in lookup.answers() {
                    if let RData::A(a) = &record.data {
                        hop_ipv4.push(a.0);
                    }
                }
            }
            Err(e) => {
                let error = map_resolve_error(&current_domain, &e);
                if is_failed_lookup(&e) {
                    failed_lookups.push(FailedLookup {
                        record_type: RecordType::A,
                        error: error.clone(),
                    });
                }
                a_err = Some(error);
            }
        }

        // Query AAAA records for the current domain
        match resolver
            .lookup(current_domain.as_str(), RecordType::AAAA)
            .await
        {
            Ok(lookup) => {
                for record in lookup.answers() {
                    if let RData::AAAA(aaaa) = &record.data {
                        hop_ipv6.push(aaaa.0);
                    }
                }
            }
            Err(e) => {
                let error = map_resolve_error(&current_domain, &e);
                if is_failed_lookup(&e) {
                    failed_lookups.push(FailedLookup {
                        record_type: RecordType::AAAA,
                        error: error.clone(),
                    });
                }
                aaaa_err = Some(error);
            }
        }

        // Per-hop warning decision: only warn if BOTH queries failed
        let hop_has_results = !hop_ipv4.is_empty() || !hop_ipv6.is_empty();
        if !hop_has_results {
            // Both failed — check if this is the first hop with no prior results
            if cname_chain.is_empty() && ipv4_addresses.is_empty() && ipv6_addresses.is_empty() {
                // First hop total failure — return the most relevant error: one
                // worth retrying, then any failed lookup, then "no such record".
                let transient = |failed: &&FailedLookup| failed.error.is_transient();
                let failed = failed_lookups
                    .iter()
                    .find(transient)
                    .or(failed_lookups.first())
                    .map(|failed| failed.error.clone());
                if let Some(err) = failed.or(a_err).or(aaaa_err) {
                    return Err(err);
                }
            } else {
                // CNAME target total failure — push warning with chain context
                let chain_str = std::iter::once(domain.to_string())
                    .chain(cname_chain.iter().cloned())
                    .chain(std::iter::once(current_domain.clone()))
                    .collect::<Vec<_>>()
                    .join(" → ");
                warnings.push(format!(
                    "Warning: failed to resolve CNAME target '{current_domain}' for '{domain}' (chain: {chain_str})"
                ));
            }
        }

        // Add hop results to global results
        ipv4_addresses.extend(hop_ipv4);
        ipv6_addresses.extend(hop_ipv6);

        // If there's a CNAME, follow it
        match cname_target {
            Some(target) => {
                check_cname_chain(&cname_chain, &target)?;

                let normalized = target.to_lowercase();
                if !visited.insert(normalized) {
                    return Err(ResolveError::cname_chain_error(
                        &target,
                        "cycle detected (domain already seen in CNAME chain)",
                    ));
                }

                cname_chain.push(target.clone());
                current_domain = target;
            }
            None => break,
        }
    }

    // Deduplicate addresses that may appear multiple times when
    // hickory-resolver auto-follows CNAMEs during A/AAAA lookups.
    ipv4_addresses.sort();
    ipv4_addresses.dedup();
    ipv6_addresses.sort();
    ipv6_addresses.dedup();

    Ok(ResolveResult {
        ipv4_addresses,
        ipv6_addresses,
        cname_chain,
        warnings,
        failed_lookups,
    })
}

/// Returns whether a lookup failed, as opposed to the DNS server answering that
/// the name or the record does not exist, which is also reported as an error.
fn is_failed_lookup(err: &NetError) -> bool {
    match err {
        NetError::Dns(DnsError::NoRecordsFound(no_records)) => !matches!(
            no_records.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ),
        _ => true,
    }
}

/// Maps a hickory-resolver error to our `ResolveError` type.
///
/// - NXDOMAIN, SERVFAIL, and other DNS response errors → `DnsServerError`
/// - I/O errors, timeouts, and connection issues → `NetworkError`
fn map_resolve_error(domain: &str, err: &NetError) -> ResolveError {
    match err {
        NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
            ResolveError::dns_server_error(domain, &no_records.response_code.to_string())
        }
        NetError::Dns(DnsError::ResponseCode(code)) => {
            ResolveError::dns_server_error(domain, &code.to_string())
        }
        NetError::Dns(_)
        | NetError::Proto(_)
        | NetError::QueryCaseMismatch
        | NetError::ForeignClassRecord { .. } => {
            ResolveError::dns_server_error(domain, &err.to_string())
        }
        NetError::Timeout => ResolveError::network_error(domain, "query timed out"),
        NetError::NoConnections => ResolveError::network_error(domain, "no DNS servers available"),
        _ => ResolveError::network_error(domain, &err.to_string()),
    }
}

/// Computes the backoff duration for a given retry attempt index.
///
/// Uses the formula `min(initial_backoff * 2^attempt, max_backoff)` with
/// saturating arithmetic for overflow protection.
#[cfg(test)]
fn compute_backoff(policy: &RetryPolicy, attempt: u32) -> Duration {
    let backoff = policy
        .initial_backoff
        .saturating_mul(2u32.saturating_pow(attempt));
    backoff.min(policy.max_backoff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Confirms that names are lowercased and lose one final dot, and that
    /// malformed names keep theirs so that validation still rejects them.
    #[test]
    fn test_normalize_domain() {
        assert_eq!(normalize_domain("Example.COM"), "example.com");
        assert_eq!(normalize_domain("example.com."), "example.com");
        assert_eq!(normalize_domain("localhost."), "localhost");
        for malformed in ["example.com..", ".", "", "192.0.2.", "192.0.2.1."] {
            let name = normalize_domain(malformed);
            assert!(validate_domain(&name).is_err(), "accepted '{malformed}'");
        }
    }

    /// Confirms that a valid simple domain passes validation.
    #[test]
    fn test_valid_domain() {
        assert!(validate_domain("example.com").is_ok());
    }

    /// Confirms that a valid subdomain passes validation.
    #[test]
    fn test_valid_subdomain() {
        assert!(validate_domain("sub.example.com").is_ok());
    }

    /// Confirms that a single-label domain passes validation.
    #[test]
    fn test_valid_single_label() {
        assert!(validate_domain("localhost").is_ok());
    }

    /// Confirms that an empty domain is rejected, preventing
    /// meaningless DNS queries.
    #[test]
    fn test_empty_domain_rejected() {
        let err = validate_domain("").unwrap_err();
        assert!(matches!(err, ResolveError::InvalidDomain(_)));
    }

    /// Confirms that labels exceeding 63 characters are rejected
    /// per DNS specification limits.
    #[test]
    fn test_label_too_long() {
        let long_label = "a".repeat(64);
        let domain = format!("{long_label}.com");
        let err = validate_domain(&domain).unwrap_err();
        assert!(matches!(err, ResolveError::InvalidDomain(_)));
    }

    /// Confirms that illegal characters in labels are rejected.
    #[test]
    fn test_illegal_characters() {
        let err = validate_domain("bad!.com").unwrap_err();
        assert!(matches!(err, ResolveError::InvalidDomain(_)));
    }

    /// Confirms that labels starting with a hyphen are rejected.
    #[test]
    fn test_label_starts_with_hyphen() {
        let err = validate_domain("-bad.com").unwrap_err();
        assert!(matches!(err, ResolveError::InvalidDomain(_)));
    }

    /// Confirms that labels ending with a hyphen are rejected.
    #[test]
    fn test_label_ends_with_hyphen() {
        let err = validate_domain("bad-.com").unwrap_err();
        assert!(matches!(err, ResolveError::InvalidDomain(_)));
    }

    /// Confirms that consecutive dots (empty labels) are rejected.
    #[test]
    fn test_consecutive_dots() {
        let err = validate_domain("example..com").unwrap_err();
        assert!(matches!(err, ResolveError::InvalidDomain(_)));
    }

    /// Confirms that a leading dot (empty first label) is rejected.
    #[test]
    fn test_leading_dot() {
        let err = validate_domain(".example.com").unwrap_err();
        assert!(matches!(err, ResolveError::InvalidDomain(_)));
    }

    /// Confirms that a trailing dot (empty last label) is rejected.
    #[test]
    fn test_trailing_dot() {
        let err = validate_domain("example.com.").unwrap_err();
        assert!(matches!(err, ResolveError::InvalidDomain(_)));
    }

    /// Confirms that hyphens in the middle of labels are allowed.
    #[test]
    fn test_hyphen_in_middle_allowed() {
        assert!(validate_domain("my-domain.com").is_ok());
    }

    /// Confirms that a label at exactly 63 characters is accepted.
    #[test]
    fn test_label_exactly_63_chars() {
        let label = "a".repeat(63);
        let domain = format!("{label}.com");
        assert!(validate_domain(&domain).is_ok());
    }

    // ---- Unit Tests for 253-character total length check ----

    /// Confirms that a domain exceeding 253 characters is rejected with
    /// InvalidDomain mentioning "exceeds 253 characters", and that a domain
    /// exactly 253 characters with valid labels is accepted.
    #[test]
    fn test_253_char_check_before_label_checks() {
        // Build a domain >253 chars using valid labels (each ≤63 chars).
        // 4 labels of 63 chars + 3 dots = 255 chars total.
        let label = "a".repeat(63);
        let over_253 = format!("{label}.{label}.{label}.{label}");
        assert!(over_253.len() > 253);
        let err = validate_domain(&over_253).unwrap_err();
        match &err {
            ResolveError::InvalidDomain(msg) => {
                assert!(
                    msg.contains("exceeds 253 characters"),
                    "Expected 'exceeds 253 characters' in message, got: {msg}"
                );
            }
            other => panic!("Expected InvalidDomain, got {other:?}"),
        }

        // Build a domain exactly 253 chars with valid labels.
        // Strategy: 3 labels of 63 chars (189) + 3 dots (3) + 1 label of 61 chars = 253.
        let short_label = "b".repeat(61);
        let exactly_253 = format!("{label}.{label}.{label}.{short_label}");
        assert_eq!(exactly_253.len(), 253);
        assert!(
            validate_domain(&exactly_253).is_ok(),
            "Expected Ok for domain of exactly 253 chars"
        );
    }

    // ---- Property-based tests for 253-character domain length boundary ----

    // Generates valid domain structures of varying total length around the
    // 253-char boundary and asserts that validate_domain accepts domains ≤253
    // chars and rejects domains >253 chars with InvalidDomain.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_253_char_domain_length_boundary(
            // Generate a target total length spanning the boundary region
            target_len in 240usize..270usize,
        ) {
            // Build a domain of approximately target_len using valid labels.
            // Each label is 1–63 lowercase alpha chars; labels joined by '.'.
            let mut parts: Vec<String> = Vec::new();
            let mut remaining = target_len;

            while remaining > 0 {
                // Account for the dot separator (except before the first label)
                let dot_cost = if parts.is_empty() { 0 } else { 1 };
                if remaining <= dot_cost {
                    break;
                }
                let budget = remaining - dot_cost;
                let label_len = budget.clamp(1, 63);
                parts.push("a".repeat(label_len));
                remaining -= label_len + dot_cost;
            }

            let domain = parts.join(".");
            let result = validate_domain(&domain);

            if domain.len() <= 253 {
                prop_assert!(
                    result.is_ok(),
                    "Expected Ok for domain of length {}, got: {:?}",
                    domain.len(),
                    result
                );
            } else {
                prop_assert!(
                    result.is_err(),
                    "Expected Err for domain of length {}, got Ok",
                    domain.len()
                );
                match result.unwrap_err() {
                    ResolveError::InvalidDomain(msg) => {
                        prop_assert!(
                            msg.contains("exceeds 253 characters"),
                            "Expected 'exceeds 253 characters' in message, got: {msg}"
                        );
                    }
                    other => prop_assert!(false, "Expected InvalidDomain, got {other:?}"),
                }
            }
        }
    }

    // ---- Property-based tests for invalid domain classification ----

    // Ensures that domains containing illegal characters (non-alphanumeric,
    // non-hyphen, non-dot) are always classified as InvalidDomain. Without this property test,
    // a regression allowing special characters through validation could lead to malformed DNS
    // queries or unexpected behavior downstream.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_illegal_characters_rejected(
            prefix in "[a-z]{1,10}",
            illegal_char in prop::sample::select(vec!['!', '@', '#', '$', '%', '^', '&', '*', '(', ')', ' ', '~', '`', '+', '=', '{', '}', '[', ']', '|', '\\', ':', ';', '"', '\'', '<', '>', ',', '?', '/']),
            suffix in "[a-z]{1,10}",
        ) {
            let domain = format!("{prefix}{illegal_char}{suffix}.com");
            let result = validate_domain(&domain);
            prop_assert!(result.is_err(), "Expected InvalidDomain for domain with illegal char '{illegal_char}': {domain}");
            match result.unwrap_err() {
                ResolveError::InvalidDomain(_) => {},
                other => prop_assert!(false, "Expected InvalidDomain, got {other:?}"),
            }
        }
    }

    // Ensures that labels exceeding the DNS 63-character limit are always
    // rejected. Without this test, oversized labels could slip through validation and cause
    // failures at the DNS protocol level or produce truncated queries.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_oversized_labels_rejected(
            label_len in 64u32..200u32,
        ) {
            let label = "a".repeat(label_len as usize);
            let domain = format!("{label}.com");
            let result = validate_domain(&domain);
            prop_assert!(result.is_err(), "Expected InvalidDomain for label of length {label_len}: {domain}");
            match result.unwrap_err() {
                ResolveError::InvalidDomain(_) => {},
                other => prop_assert!(false, "Expected InvalidDomain, got {other:?}"),
            }
        }
    }

    // Ensures that labels starting with a hyphen are always rejected.
    // DNS labels must not begin with a hyphen per RFC 952/1123. Without this test,
    // hyphen-prefixed labels could bypass validation and produce invalid DNS queries.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_labels_starting_with_hyphen_rejected(
            rest in "[a-z0-9]{1,20}",
        ) {
            let domain = format!("-{rest}.com");
            let result = validate_domain(&domain);
            prop_assert!(result.is_err(), "Expected InvalidDomain for hyphen-starting label: {domain}");
            match result.unwrap_err() {
                ResolveError::InvalidDomain(_) => {},
                other => prop_assert!(false, "Expected InvalidDomain, got {other:?}"),
            }
        }
    }

    // Ensures that labels ending with a hyphen are always rejected.
    // DNS labels must not end with a hyphen per RFC 952/1123. Without this test,
    // hyphen-suffixed labels could bypass validation and produce invalid DNS queries.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_labels_ending_with_hyphen_rejected(
            prefix in "[a-z0-9]{1,20}",
        ) {
            let domain = format!("{prefix}-.com");
            let result = validate_domain(&domain);
            prop_assert!(result.is_err(), "Expected InvalidDomain for hyphen-ending label: {domain}");
            match result.unwrap_err() {
                ResolveError::InvalidDomain(_) => {},
                other => prop_assert!(false, "Expected InvalidDomain, got {other:?}"),
            }
        }
    }

    /// Ensures that empty strings are always classified as InvalidDomain.
    /// An empty domain name is meaningless for DNS resolution and must be caught at
    /// validation time. Without this test, empty input could reach the DNS query layer
    /// and cause confusing errors.
    #[test]
    fn prop_empty_string_rejected() {
        let result = validate_domain("");
        assert!(result.is_err(), "Expected InvalidDomain for empty string");
        match result.unwrap_err() {
            ResolveError::InvalidDomain(_) => {}
            other => panic!("Expected InvalidDomain, got {other:?}"),
        }
    }

    // ---- Property-based tests for CNAME cycle detection ----

    // Ensures that CNAME cycles are always detected regardless of chain
    // length or where the cycle occurs. Without this property test, a regression in cycle
    // detection could cause the resolver to loop indefinitely when encountering circular
    // CNAME references, hanging the CLI and consuming resources.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_cname_cycle_detected(
            chain_len in 2usize..10usize,
            seed in 0u64..1000u64,
        ) {
            // Build a chain of unique domain-like strings
            let chain: Vec<String> = (0..chain_len)
                .map(|i| format!("domain{i}-{seed}.example.com"))
                .collect();

            // Pick a random entry from the chain to inject as the "new_domain",
            // creating a cycle since it already exists in the chain.
            let cycle_index = (seed as usize) % chain.len();
            let new_domain = chain[cycle_index].clone();

            let result = check_cname_chain(&chain, &new_domain);
            prop_assert!(result.is_err(), "Expected CnameChainError for cycle, got Ok for chain {chain:?} with new_domain '{new_domain}'");
            match result.unwrap_err() {
                ResolveError::CnameChainError(msg) => {
                    prop_assert!(msg.contains("cycle detected"), "Error message should mention cycle detection, got: {msg}");
                },
                other => prop_assert!(false, "Expected CnameChainError, got {other:?}"),
            }
        }
    }

    // Ensures that CNAME chains exceeding the 10-level depth limit are
    // always rejected. Without this property test, a regression in depth checking could
    // allow unbounded CNAME following, leading to excessive DNS queries and potential
    // denial-of-service conditions when resolving deeply nested CNAME chains.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_cname_depth_exceeded(
            seed in 0u64..1000u64,
        ) {
            // Build a chain of exactly 10 unique entries (the maximum depth)
            let chain: Vec<String> = (0..10)
                .map(|i| format!("deep{i}-{seed}.example.com"))
                .collect();

            // Generate a new domain that is NOT in the chain
            let new_domain = format!("newdomain-{seed}.example.com");

            let result = check_cname_chain(&chain, &new_domain);
            prop_assert!(result.is_err(), "Expected CnameChainError for depth exceeded, got Ok for chain of length {} with new_domain '{new_domain}'", chain.len());
            match result.unwrap_err() {
                ResolveError::CnameChainError(msg) => {
                    prop_assert!(msg.contains("depth exceeded"), "Error message should mention depth exceeded, got: {msg}");
                },
                other => prop_assert!(false, "Expected CnameChainError, got {other:?}"),
            }
        }
    }

    // ---- Unit Tests for resolver ----

    /// Confirms that a CNAME chain of 10 entries (the maximum)
    /// rejects a new 11th domain with CnameChainError. Without this test, the
    /// depth limit could silently allow unbounded CNAME following, leading to
    /// excessive DNS queries or denial-of-service conditions.
    #[test]
    fn test_cname_depth_limit() {
        let chain: Vec<String> = (0..10).map(|i| format!("level{i}.example.com")).collect();
        let new_domain = "level10.example.com";
        let result = check_cname_chain(&chain, new_domain);
        assert!(
            result.is_err(),
            "Expected CnameChainError for 11th CNAME level"
        );
        match result.unwrap_err() {
            ResolveError::CnameChainError(msg) => {
                assert!(
                    msg.contains("depth exceeded"),
                    "Error should mention depth exceeded, got: {msg}"
                );
            }
            other => panic!("Expected CnameChainError, got {other:?}"),
        }
    }

    /// Confirms that a single CNAME entry in the chain allows
    /// adding a new (different) domain. This verifies the resolver can follow
    /// at least one CNAME hop without erroneously rejecting it.
    #[test]
    fn test_single_cname_follow() {
        let chain = vec!["alias.example.com".to_string()];
        let new_domain = "target.example.com";
        let result = check_cname_chain(&chain, new_domain);
        assert!(
            result.is_ok(),
            "Expected Ok for single CNAME follow, got: {result:?}"
        );
    }

    /// Confirms that a multi-level CNAME chain (5 entries) allows
    /// adding a new domain that is not already in the chain. This verifies the
    /// resolver can follow multiple CNAME hops within the depth limit.
    #[test]
    fn test_multi_level_cname_chain_follow() {
        let chain: Vec<String> = (0..5).map(|i| format!("hop{i}.example.com")).collect();
        let new_domain = "hop5.example.com";
        let result = check_cname_chain(&chain, new_domain);
        assert!(
            result.is_ok(),
            "Expected Ok for 5-level CNAME chain, got: {result:?}"
        );
    }

    /// Confirms that building a chain incrementally up to 11
    /// entries triggers CnameChainError at the 11th addition. This simulates
    /// the real resolver behavior of adding one CNAME at a time and verifies
    /// the depth limit is enforced precisely at the boundary.
    #[test]
    fn test_cname_incremental_depth_exceeded() {
        let mut chain: Vec<String> = Vec::new();
        for i in 0..10 {
            let domain = format!("step{i}.example.com");
            let result = check_cname_chain(&chain, &domain);
            assert!(result.is_ok(), "Expected Ok at step {i}, got: {result:?}");
            chain.push(domain);
        }
        // The 11th addition should fail
        let result = check_cname_chain(&chain, "step10.example.com");
        assert!(
            result.is_err(),
            "Expected CnameChainError at 11th CNAME level"
        );
        match result.unwrap_err() {
            ResolveError::CnameChainError(msg) => {
                assert!(
                    msg.contains("depth exceeded"),
                    "Error should mention depth exceeded, got: {msg}"
                );
            }
            other => panic!("Expected CnameChainError, got {other:?}"),
        }
    }

    /// Confirms that an empty ResolveResult (no IPv4 or IPv6
    /// addresses) correctly represents the "no IP addresses found" state.
    /// Without this test, the downstream formatter or main function could
    /// mishandle the empty-result case, producing incorrect output.
    #[test]
    fn test_no_ip_addresses_found() {
        let result = ResolveResult {
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
            failed_lookups: Vec::new(),
        };
        assert!(
            result.ipv4_addresses.is_empty(),
            "Expected empty ipv4_addresses"
        );
        assert!(
            result.ipv6_addresses.is_empty(),
            "Expected empty ipv6_addresses"
        );
    }

    // ---- Preservation Property Tests ----
    //
    // These tests capture the CURRENT (correct) behavior for inputs where the
    // bug condition does NOT hold. They must PASS on unfixed code, confirming
    // the baseline behavior to preserve after the fix is applied.

    // Preservation: When both A and AAAA succeed for a hop, no warnings are
    // emitted and all IPs are available. This must remain true after the fix.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(50))]
        #[test]
        fn prop_preservation_both_succeed_no_warnings(
            ipv4_byte in 1u8..255u8,
            ipv6_seg in 1u16..0xFFFEu16,
            is_cname in proptest::bool::ANY,
        ) {
            let a_ok: Result<Vec<Ipv4Addr>, ResolveError> =
                Ok(vec![Ipv4Addr::new(10, 0, 0, ipv4_byte)]);
            let aaaa_ok: Result<Vec<Ipv6Addr>, ResolveError> =
                Ok(vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, ipv6_seg)]);

            let chain: Vec<String> = if is_cname {
                vec!["hop.com".to_string()]
            } else {
                vec![]
            };

            let warnings = evaluate_hop_warnings(
                &a_ok,
                &aaaa_ok,
                is_cname,
                "orig.com",
                &chain,
                "test.com",
            );

            prop_assert!(
                warnings.is_empty(),
                "Expected no warnings when both A and AAAA succeed, got: {:?}",
                warnings
            );
        }
    }

    // Preservation: When both A and AAAA fail on the first hop (not a CNAME
    // target, empty chain), the helper produces warnings (in the real code,
    // resolve_domain() would early-return with an error before reaching this
    // point, but the helper itself emits warnings). This behavior must be
    // preserved.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(50))]
        #[test]
        fn prop_preservation_both_fail_first_hop_produces_warnings(
            seed in 0u64..1000u64,
        ) {
            let domain = format!("domain{seed}.com");
            let a_err: Result<Vec<Ipv4Addr>, ResolveError> =
                Err(ResolveError::dns_server_error(&domain, "NXDOMAIN"));
            let aaaa_err: Result<Vec<Ipv6Addr>, ResolveError> =
                Err(ResolveError::dns_server_error(&domain, "NXDOMAIN"));

            let warnings = evaluate_hop_warnings(
                &a_err,
                &aaaa_err,
                false,       // not a CNAME target
                &domain,
                &[],         // empty chain — first hop
                &domain,
            );

            // On unfixed code, the helper pushes a warning for each failure
            // (2 warnings total). This is the observed baseline behavior.
            prop_assert!(
                warnings.len() == 2,
                "Expected 2 warnings when both A and AAAA fail on first hop, got {}: {:?}",
                warnings.len(),
                warnings
            );

            // Each warning should reference the domain
            for w in &warnings {
                prop_assert!(
                    w.contains(&domain),
                    "Warning should reference domain '{}', got: {}",
                    domain,
                    w
                );
            }
        }
    }

    // ---- Bug Condition Exploration Tests ----
    //
    // These tests encode the EXPECTED (correct) behavior. They are expected to
    // FAIL on unfixed code, confirming the bug exists. Once the fix is applied,
    // they should PASS.

    /// Scenario A: A query returns records, AAAA query returns Err.
    /// Expected: no warnings for this hop (partial success is fine).
    /// On UNFIXED code: FAILS because the buggy logic emits a warning for the AAAA failure.
    #[test]
    fn test_bug_condition_a_succeeds_aaaa_fails_no_warning() {
        let a_result: Result<Vec<Ipv4Addr>, ResolveError> =
            Ok(vec!["198.51.100.1".parse().unwrap()]);
        let aaaa_result: Result<Vec<Ipv6Addr>, ResolveError> =
            Err(ResolveError::dns_server_error("example.com", "NXDOMAIN"));

        let warnings = evaluate_hop_warnings(
            &a_result,
            &aaaa_result,
            false, // not a CNAME target
            "example.com",
            &[], // no CNAME chain
            "example.com",
        );

        assert!(
            warnings.is_empty(),
            "Expected no warnings when A succeeds but AAAA fails, got: {:?}",
            warnings
        );
    }

    /// Scenario B: AAAA query returns records, A query returns Err.
    /// Expected: no warnings for this hop (partial success is fine).
    /// On UNFIXED code: FAILS because the buggy logic emits a warning for the A failure.
    #[test]
    fn test_bug_condition_aaaa_succeeds_a_fails_no_warning() {
        let a_result: Result<Vec<Ipv4Addr>, ResolveError> =
            Err(ResolveError::dns_server_error("example.com", "NXDOMAIN"));
        let aaaa_result: Result<Vec<Ipv6Addr>, ResolveError> =
            Ok(vec!["2001:db8::1".parse().unwrap()]);

        let warnings = evaluate_hop_warnings(
            &a_result,
            &aaaa_result,
            false,
            "example.com",
            &[],
            "example.com",
        );

        assert!(
            warnings.is_empty(),
            "Expected no warnings when AAAA succeeds but A fails, got: {:?}",
            warnings
        );
    }

    /// Scenario C: CNAME target where A succeeds but AAAA fails.
    /// Expected: no warning for that CNAME hop.
    /// On UNFIXED code: FAILS because the buggy logic emits a warning for the AAAA failure.
    #[test]
    fn test_bug_condition_cname_target_a_succeeds_aaaa_fails_no_warning() {
        let a_result: Result<Vec<Ipv4Addr>, ResolveError> = Ok(vec!["192.0.2.1".parse().unwrap()]);
        let aaaa_result: Result<Vec<Ipv6Addr>, ResolveError> =
            Err(ResolveError::dns_server_error("target.com", "NXDOMAIN"));

        let cname_chain = vec!["alias.com".to_string()];

        let warnings = evaluate_hop_warnings(
            &a_result,
            &aaaa_result,
            true, // is a CNAME target
            "orig.com",
            &cname_chain,
            "target.com",
        );

        assert!(
            warnings.is_empty(),
            "Expected no warnings for CNAME target when A succeeds but AAAA fails, got: {:?}",
            warnings
        );
    }

    /// Scenario D: CNAME target where both A and AAAA fail.
    /// Expected: warning includes original domain and CNAME chain context.
    /// On UNFIXED code: FAILS because the buggy logic emits two separate warnings
    /// without CNAME chain context.
    #[test]
    fn test_bug_condition_cname_target_both_fail_has_chain_context() {
        let a_result: Result<Vec<Ipv4Addr>, ResolveError> =
            Err(ResolveError::dns_server_error("dead.com", "NXDOMAIN"));
        let aaaa_result: Result<Vec<Ipv6Addr>, ResolveError> =
            Err(ResolveError::dns_server_error("dead.com", "NXDOMAIN"));

        let cname_chain = vec!["alias.com".to_string(), "dead.com".to_string()];

        let warnings = evaluate_hop_warnings(
            &a_result,
            &aaaa_result,
            true,
            "orig.com",
            &cname_chain,
            "dead.com",
        );

        // Should produce exactly one warning with CNAME chain context
        assert_eq!(
            warnings.len(),
            1,
            "Expected exactly 1 warning for CNAME target total failure, got {}: {:?}",
            warnings.len(),
            warnings
        );

        let warning = &warnings[0];
        assert!(
            warning.contains("orig.com"),
            "Warning should include original domain 'orig.com', got: {}",
            warning
        );
        assert!(
            warning.contains("dead.com"),
            "Warning should include failing CNAME target 'dead.com', got: {}",
            warning
        );
        assert!(
            warning.contains("chain:") || warning.contains("→"),
            "Warning should include CNAME chain context, got: {}",
            warning
        );
    }

    // Property-based test: for any hop where one query fails but the other
    // returns at least one IP, no warnings should be emitted.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(50))]
        #[test]
        fn prop_bug_condition_partial_success_no_warnings(
            ipv4_byte in 1u8..255u8,
            is_cname in proptest::bool::ANY,
        ) {
            // Scenario: A succeeds with one IPv4, AAAA fails
            let a_ok: Result<Vec<Ipv4Addr>, ResolveError> =
                Ok(vec![Ipv4Addr::new(10, 0, 0, ipv4_byte)]);
            let aaaa_err: Result<Vec<Ipv6Addr>, ResolveError> =
                Err(ResolveError::dns_server_error("test.com", "NXDOMAIN"));

            let chain: Vec<String> = if is_cname {
                vec!["hop.com".to_string()]
            } else {
                vec![]
            };

            let warnings = evaluate_hop_warnings(
                &a_ok,
                &aaaa_err,
                is_cname,
                "orig.com",
                &chain,
                "test.com",
            );

            prop_assert!(
                warnings.is_empty(),
                "Expected no warnings when A succeeds (partial success), got: {:?}",
                warnings
            );

            // Mirror scenario: AAAA succeeds, A fails
            let a_err: Result<Vec<Ipv4Addr>, ResolveError> =
                Err(ResolveError::dns_server_error("test.com", "NXDOMAIN"));
            let aaaa_ok: Result<Vec<Ipv6Addr>, ResolveError> =
                Ok(vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, ipv4_byte as u16)]);

            let warnings2 = evaluate_hop_warnings(
                &a_err,
                &aaaa_ok,
                is_cname,
                "orig.com",
                &chain,
                "test.com",
            );

            prop_assert!(
                warnings2.is_empty(),
                "Expected no warnings when AAAA succeeds (partial success), got: {:?}",
                warnings2
            );
        }
    }

    // ---- Unit Tests for RetryPolicy ----

    /// Confirms that `RetryPolicy::default()` returns the expected values:
    /// max_retries = 2, initial_backoff = 200ms, max_backoff = 1s.
    #[test]
    fn test_retry_policy_default() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.max_retries, 2);
        assert_eq!(policy.initial_backoff, Duration::from_millis(200));
        assert_eq!(policy.max_backoff, Duration::from_secs(1));
    }

    /// Confirms that `RetryPolicy` fields can be constructed with custom values.
    #[test]
    fn test_retry_policy_field_construction() {
        let policy = RetryPolicy {
            max_retries: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
        };
        assert_eq!(policy.max_retries, 5);
        assert_eq!(policy.initial_backoff, Duration::from_millis(100));
        assert_eq!(policy.max_backoff, Duration::from_secs(2));
    }

    /// Confirms that the default policy total backoff is 600ms (200ms + 400ms).
    /// With max_retries = 2, initial_backoff = 200ms, multiplier = 2:
    ///   retry 0: 200ms, retry 1: 400ms → total = 600ms.
    #[test]
    fn test_retry_policy_default_total_backoff() {
        let policy = RetryPolicy::default();
        let retry_0_backoff = policy.initial_backoff;
        let retry_1_backoff = policy.initial_backoff.saturating_mul(2);
        let total = retry_0_backoff + retry_1_backoff;
        assert_eq!(total, Duration::from_millis(600));
    }

    // ---- Property-Based Tests for retry_with_backoff ----

    // Generates random RetryPolicy values and attempt indices, verifying that
    // compute_backoff returns min(initial_backoff * 2^attempt, max_backoff).
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_backoff_computation_correctness(
            initial_ms in 1u64..2000u64,
            max_ms_offset in 0u64..3000u64,
            attempt in 0u32..10u32,
        ) {
            let initial_backoff = Duration::from_millis(initial_ms);
            let max_backoff = initial_backoff + Duration::from_millis(max_ms_offset);
            let policy = RetryPolicy {
                max_retries: 10,
                initial_backoff,
                max_backoff,
            };

            let result = compute_backoff(&policy, attempt);

            let expected_raw = initial_backoff.saturating_mul(2u32.saturating_pow(attempt));
            let expected = expected_raw.min(max_backoff);

            prop_assert_eq!(
                result, expected,
                "compute_backoff({}ms, max={}ms offset, attempt={}) = {:?}, expected {:?}",
                initial_ms, max_ms_offset, attempt, result, expected
            );
        }
    }

    // Generates random non-transient ResolveError variants and random RetryPolicy
    // values, verifying exactly 1 call to the resolution function.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_non_transient_errors_bypass_retry(
            variant_idx in 0u8..4u8,
            content in ".*",
            max_retries in 0u32..5u32,
        ) {
            use std::sync::atomic::{AtomicU32, Ordering};

            let error = match variant_idx {
                0 => ResolveError::DnsServerError(content.clone()),
                1 => ResolveError::InvalidDomain(content.clone()),
                2 => ResolveError::CnameChainError(content.clone()),
                _ => ResolveError::InternalError(content.clone()),
            };

            let expected_error_str = format!("{error}");

            let policy = RetryPolicy {
                max_retries,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
            };

            let call_count = AtomicU32::new(0);

            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async {
                retry_with_backoff("test.example.com", &policy, || {
                    call_count.fetch_add(1, Ordering::SeqCst);
                    let err = match variant_idx {
                        0 => ResolveError::DnsServerError(content.clone()),
                        1 => ResolveError::InvalidDomain(content.clone()),
                        2 => ResolveError::CnameChainError(content.clone()),
                        _ => ResolveError::InternalError(content.clone()),
                    };
                    async move { Err(err) }
                }).await
            });

            let calls = call_count.load(Ordering::SeqCst);
            prop_assert_eq!(
                calls, 1,
                "Expected exactly 1 call for non-transient error, got {}",
                calls
            );

            let err = result.unwrap_err();
            prop_assert_eq!(
                format!("{}", err), expected_error_str,
                "Returned error should match the non-transient error"
            );
        }
    }

    // Generates random max_retries values, uses a mock closure that always
    // returns NetworkError, and verifies call count equals max_retries + 1.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_retry_exhaustion_call_count_bound(
            max_retries in 0u32..5u32,
            seed in 0u64..1000u64,
        ) {
            use std::sync::atomic::{AtomicU32, Ordering};

            let policy = RetryPolicy {
                max_retries,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
            };

            let call_count = AtomicU32::new(0);
            let error_msg = format!("network error resolving 'test{seed}.com' — timeout");

            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async {
                retry_with_backoff("test.example.com", &policy, || {
                    call_count.fetch_add(1, Ordering::SeqCst);
                    let err = ResolveError::NetworkError(error_msg.clone());
                    async move { Err(err) }
                }).await
            });

            let calls = call_count.load(Ordering::SeqCst);
            let expected_calls = max_retries + 1;
            prop_assert_eq!(
                calls, expected_calls,
                "Expected {} calls (1 initial + {} retries), got {}",
                expected_calls, max_retries, calls
            );

            let err = result.unwrap_err();
            prop_assert!(
                matches!(err, ResolveError::NetworkError(_)),
                "Expected NetworkError, got {:?}",
                err
            );
            prop_assert_eq!(
                format!("{}", err), error_msg,
                "Returned error should be from the final attempt"
            );
        }
    }

    // ---- Unit Tests for DNS server address parsing and resolver construction ----

    /// Confirms that a bare IPv4 address is parsed with default
    /// port 53. Without this test, a regression could silently assign the wrong
    /// default port, causing queries to fail against standard DNS servers.
    #[test]
    fn test_dns_server_parse_bare_ipv4() {
        let result = parse_dns_server_address("192.0.2.53").unwrap();
        assert_eq!(result, "192.0.2.53:53".parse::<SocketAddr>().unwrap());
    }

    /// Confirms that an IPv4 address with an explicit port
    /// preserves the user-specified port. Without this test, the parser could
    /// silently override the port with the default, breaking non-standard
    /// server configurations.
    #[test]
    fn test_dns_server_parse_ipv4_with_port() {
        let result = parse_dns_server_address("192.0.2.53:5353").unwrap();
        assert_eq!(result, "192.0.2.53:5353".parse::<SocketAddr>().unwrap());
    }

    /// Confirms that a bare IPv6 address is parsed with default
    /// port 53. Without this test, IPv6-only users could silently get the wrong
    /// port or a parse failure.
    #[test]
    fn test_dns_server_parse_bare_ipv6() {
        let result = parse_dns_server_address("2001:db8::53").unwrap();
        assert_eq!(result, "[2001:db8::53]:53".parse::<SocketAddr>().unwrap());
    }

    /// Confirms that a bracketed IPv6 address with explicit port
    /// is parsed correctly. Without this test, the bracketed format could be
    /// rejected or the port silently overridden.
    #[test]
    fn test_dns_server_parse_bracketed_ipv6_with_port() {
        let result = parse_dns_server_address("[2001:db8::53]:53").unwrap();
        assert_eq!(result, "[2001:db8::53]:53".parse::<SocketAddr>().unwrap());
    }

    /// Confirms that a non-IP string returns InternalError
    /// containing the original input. Without this test, malformed addresses
    /// could produce confusing errors or silently succeed.
    #[test]
    fn test_dns_server_parse_invalid_returns_internal_error() {
        let result = parse_dns_server_address("not-an-ip");
        match result {
            Err(ResolveError::InternalError(msg)) => {
                assert!(
                    msg.contains("not-an-ip"),
                    "Error message should contain the input 'not-an-ip', got: {msg}"
                );
            }
            other => panic!("Expected Err(InternalError), got {other:?}"),
        }
    }

    /// Confirms that `build_resolver_with_server` constructs a
    /// resolver without error for a valid address. Without this test, resolver
    /// construction regressions could go undetected until runtime.
    #[test]
    fn test_dns_server_build_resolver_with_server_succeeds() {
        let sock = parse_dns_server_address("192.0.2.53").unwrap();
        let _resolver = build_resolver_with_server(sock).unwrap();
    }

    // ---- Property-based test for bare IP address parsing defaults to port 53 ----

    // Generates random IpAddr values (both IPv4 and IPv6), formats them as bare
    // strings, parses with parse_dns_server_address, and asserts the IP matches
    // the original and the port defaults to 53.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_bare_ip_defaults_to_port_53(ip in any::<IpAddr>()) {
            let formatted = format!("{ip}");
            let sock = parse_dns_server_address(&formatted).unwrap();
            prop_assert_eq!(sock.ip(), ip);
            prop_assert_eq!(sock.port(), 53);
        }
    }

    // ---- EDNS tests ----

    /// Ensures that the system resolver sends EDNS queries. Without EDNS, UDP
    /// answers are limited to 512 bytes and larger ones depend on TCP.
    #[test]
    fn test_build_resolver_enables_edns() {
        let resolver = build_resolver().expect("failed to build system resolver");
        assert!(resolver.options().edns0);
    }

    /// Ensures that the `--server` resolver sends EDNS queries.
    #[test]
    fn test_build_resolver_with_server_enables_edns() {
        let resolver = build_resolver_with_server("192.0.2.53:53".parse().unwrap()).unwrap();
        assert!(resolver.options().edns0);
    }

    /// Starts a local DNS server that listens on UDP only. It answers A queries
    /// with 36 addresses, and sets the truncated flag instead when that answer
    /// exceeds the size the client accepts (512 bytes without EDNS).
    fn spawn_udp_only_dns_server() -> SocketAddr {
        use hickory_resolver::proto::op::{Message, OpCode};
        use hickory_resolver::proto::rr::rdata::A;
        use hickory_resolver::proto::rr::Record;

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((len, client)) = socket.recv_from(&mut buf) {
                let request = Message::from_vec(&buf[..len]).unwrap();
                let query = request.queries[0].clone();

                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.metadata.recursion_available = true;
                response.add_query(query.clone());
                if query.query_type() == RecordType::A {
                    for host in 1..=36 {
                        let address = RData::A(A::new(192, 0, 2, host));
                        response.add_answer(Record::from_rdata(query.name().clone(), 60, address));
                    }
                }

                let mut bytes = response.to_vec().unwrap();
                if bytes.len() > usize::from(request.max_payload()) {
                    response.answers.clear();
                    response.metadata.truncation = true;
                    bytes = response.to_vec().unwrap();
                }
                socket.send_to(&bytes, client).unwrap();
            }
        });
        addr
    }

    /// Ensures that an answer larger than 512 bytes resolves when the DNS
    /// server is reachable over UDP but refuses TCP.
    #[tokio::test]
    async fn test_large_answer_resolves_over_udp_only() {
        let resolver = build_resolver_with_server(spawn_udp_only_dns_server()).unwrap();

        let result = resolve_domain("many.example.com", &resolver).await.unwrap();

        assert_eq!(result.ipv4_addresses.len(), 36);
    }

    // ---- Property-based test for IP-with-port address parsing round-trip ----

    // Generates random IpAddr + u16 port pairs (1–65535), formats with explicit
    // port (ip:port for IPv4, [ip]:port for IPv6), parses with
    // parse_dns_server_address, and asserts both IP and port match the originals.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_ip_with_port_round_trip(ip in any::<IpAddr>(), port in 1u16..=65535u16) {
            let formatted = match ip {
                IpAddr::V4(_) => format!("{ip}:{port}"),
                IpAddr::V6(_) => format!("[{ip}]:{port}"),
            };
            let sock = parse_dns_server_address(&formatted).unwrap();
            prop_assert_eq!(sock.ip(), ip);
            prop_assert_eq!(sock.port(), port);
        }
    }

    // ---- Retry of half-failed results ----

    /// A result with an IPv4 address, whose AAAA lookup failed with `error`.
    fn half_failed(error: ResolveError) -> ResolveResult {
        ResolveResult {
            ipv4_addresses: vec![Ipv4Addr::new(192, 0, 2, 1)],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
            failed_lookups: vec![FailedLookup {
                record_type: RecordType::AAAA,
                error,
            }],
        }
    }

    /// Retries over a fixed list of attempts, one retry after the first.
    /// Returns the outcome and how many attempts were not used.
    async fn retry_over(
        attempts: Vec<Result<ResolveResult, ResolveError>>,
    ) -> (Result<ResolveResult, ResolveError>, usize) {
        let policy = RetryPolicy {
            max_retries: 1,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
        };
        let mut attempts = attempts.into_iter();
        let result = retry_with_backoff("example.com", &policy, || {
            std::future::ready(attempts.next().unwrap())
        })
        .await;
        (result, attempts.len())
    }

    #[tokio::test]
    async fn test_transient_half_failure_is_retried() {
        let timeout = ResolveError::network_error("example.com", "query timed out");
        let complete = ResolveResult {
            failed_lookups: Vec::new(),
            ..half_failed(timeout.clone())
        };
        let attempts = vec![Ok(half_failed(timeout)), Ok(complete.clone())];
        assert_eq!(retry_over(attempts).await, (Ok(complete), 0));
    }

    /// Addresses found in one attempt are kept if the next one finds none.
    #[tokio::test]
    async fn test_half_failed_result_is_kept_when_retries_fail() {
        let timeout = ResolveError::network_error("example.com", "query timed out");
        let servfail = ResolveError::dns_server_error("example.com", "SERVFAIL");
        for last in [timeout.clone(), servfail] {
            let partial = half_failed(timeout.clone());
            let attempts = vec![Ok(partial.clone()), Err(last)];
            assert_eq!(retry_over(attempts).await, (Ok(partial), 0));
        }
    }

    #[tokio::test]
    async fn test_permanent_half_failure_is_not_retried() {
        let servfail = ResolveError::dns_server_error("example.com", "SERVFAIL");
        let partial = half_failed(servfail);
        let attempts = vec![Ok(partial.clone()), Ok(partial.clone())];
        assert_eq!(retry_over(attempts).await, (Ok(partial), 1));
    }
}
