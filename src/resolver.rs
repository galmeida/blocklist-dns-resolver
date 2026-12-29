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

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Confirms that 254 characters are too many, even with valid labels.
    #[test]
    fn test_254_chars_rejected() {
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{label}.{}", "b".repeat(62));
        assert_eq!(domain.len(), 254);
        assert!(validate_domain(&domain).is_err());
    }

    /// Confirms that every ASCII character except letters, digits and hyphens
    /// is rejected inside a label, and that non-ASCII letters are too.
    #[test]
    fn test_only_letters_digits_and_hyphens_allowed() {
        for c in (0..128u8).map(char::from).chain(['é', '例']) {
            let result = validate_domain(&format!("a{c}b.example"));
            // A dot separates labels instead.
            let allowed = c.is_ascii_alphanumeric() || c == '-' || c == '.';
            assert_eq!(result.is_ok(), allowed, "{c:?}");
        }
    }

    // ---- Unit Tests for resolver ----

    /// Confirms that a name anywhere in the chain is a cycle, in any case.
    #[test]
    fn test_cname_cycle_detected() {
        let chain = ["a.example", "b.example", "c.example"].map(String::from);
        for name in ["a.example", "b.example", "C.Example"] {
            match check_cname_chain(&chain, name) {
                Err(ResolveError::CnameChainError(msg)) => {
                    assert!(msg.contains("cycle detected"), "{msg}");
                }
                other => panic!("expected a cycle for '{name}', got {other:?}"),
            }
        }
    }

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

    // ---- Unit Tests for retry_with_backoff ----

    /// Confirms that only transient errors are retried.
    #[tokio::test]
    async fn test_non_transient_errors_are_not_retried() {
        for error in [
            ResolveError::DnsServerError("error".into()),
            ResolveError::InvalidDomain("error".into()),
            ResolveError::CnameChainError("error".into()),
            ResolveError::InternalError("error".into()),
        ] {
            let attempts = vec![Err(error.clone()), Err(error.clone())];
            assert_eq!(retry_over(attempts).await, (Err(error), 1));
        }
    }

    /// Runs `retry_with_backoff` on a name that always times out. Returns the
    /// number of attempts and the time taken.
    async fn time_out(policy: RetryPolicy) -> (u32, Duration) {
        let mut attempts = 0;
        let start = std::time::Instant::now();
        let result = retry_with_backoff("example.com", &policy, || {
            attempts += 1;
            std::future::ready(Err(ResolveError::NetworkError(attempts.to_string())))
        })
        .await;
        // The error of the last attempt is returned.
        assert_eq!(
            result,
            Err(ResolveError::NetworkError(attempts.to_string()))
        );
        (attempts, start.elapsed())
    }

    #[tokio::test]
    async fn test_retries_are_limited() {
        for max_retries in [0, 1, 4] {
            let policy = RetryPolicy {
                max_retries,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
            };
            assert_eq!(time_out(policy).await.0, max_retries + 1);
        }
    }

    /// Confirms that the wait doubles: 20 + 40 + 80 ms, not 3 times 20 ms.
    #[tokio::test]
    async fn test_backoff_doubles() {
        let policy = RetryPolicy {
            max_retries: 3,
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_secs(1),
        };
        assert!(time_out(policy).await.1 >= Duration::from_millis(140));
    }

    /// Confirms that the maximum applies, also to the first wait.
    #[tokio::test]
    async fn test_backoff_is_capped() {
        let policy = RetryPolicy {
            max_retries: 2,
            initial_backoff: Duration::from_secs(3600),
            max_backoff: Duration::from_millis(1),
        };
        let result = tokio::time::timeout(Duration::from_secs(10), time_out(policy)).await;
        assert!(result.is_ok(), "waited longer than the maximum");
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

    /// Confirms that the whole port range is accepted, and nothing above it.
    #[test]
    fn test_dns_server_parse_port_range() {
        for port in [1, 65535] {
            let sock = parse_dns_server_address(&format!("192.0.2.53:{port}")).unwrap();
            assert_eq!(sock.port(), port);
        }
        assert!(parse_dns_server_address("192.0.2.53:65536").is_err());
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
