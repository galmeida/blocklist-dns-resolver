#[cfg(test)]
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;

use std::sync::Arc;

use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::Resolver;
use ipnet::IpNet;

use crate::metrics::Metrics;
use crate::resolver::validate_domain;

/// Structured reason for an IP exclusion, carrying the exclusion entry
/// text and the optional inline comment from the exclusion file.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ExclusionReason {
    /// The exclusion list entry text (IP string, domain name, or wildcard pattern).
    pub(crate) entry: String,
    /// The inline comment from the exclusion file, or empty string if none.
    pub(crate) comment: String,
}

/// A single CIDR-based exclusion entry, storing the parsed network,
/// the user's original text, and the optional inline comment.
#[derive(Clone, Debug, PartialEq)]
pub struct CidrEntry {
    /// The parsed CIDR network (e.g., 192.168.1.0/24 or ::1/128).
    pub network: IpNet,
    /// The verbatim text from the exclusion file (e.g., "192.168.1.1"
    /// for a bare IP, "10.0.0.0/8" for explicit CIDR, or "example.com"
    /// for a domain entry whose resolved IPs are inserted as CIDR entries).
    pub original_text: String,
    /// The inline comment from the exclusion file, or empty string.
    pub comment: String,
}

/// Holds the parsed exclusion configuration: an ordered sequence of
/// CIDR entries (replacing the old HashMap) and wildcard patterns.
#[derive(Debug, Clone)]
pub struct ExclusionConfig {
    /// CIDR entries in file order. Bare IPs are stored as /32 or /128.
    pub cidr_entries: Vec<CidrEntry>,
    /// Wildcard patterns as `(pattern, base_domain, comment)` triples.
    pub wildcards: Vec<(String, String, String)>,
}

impl ExclusionConfig {
    /// Creates an empty config (no exclusions).
    pub fn empty() -> Self {
        Self {
            cidr_entries: Vec::new(),
            wildcards: Vec::new(),
        }
    }

    /// Returns the first CIDR entry that contains the given IP address,
    /// traversing entries in file order (first-entry-wins).
    pub fn find_cidr_match(&self, ip: IpAddr) -> Option<&CidrEntry> {
        self.cidr_entries.iter().find(|entry| entry.network.contains(&ip))
    }

    /// Use this to check whether a CIDR input overlaps with any exclusion entry.
    ///
    /// Returns the first exclusion CIDR entry that overlaps with `net`, or `None`.
    /// Two valid CIDR networks overlap if and only if one contains the other (valid
    /// CIDRs are power-of-2 aligned, so partial overlap cannot occur). A overlaps B
    /// if A's network address is in B, or B's network address is in A.
    pub fn find_cidr_overlap(&self, net: IpNet) -> Option<&CidrEntry> {
        self.cidr_entries.iter().find(|entry| {
            entry.network.contains(&net.network())
                || net.contains(&entry.network.network())
        })
    }

    /// Returns true if this config has no exclusions at all.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.cidr_entries.is_empty() && self.wildcards.is_empty()
    }
}

/// Checks if `domain` matches the wildcard base domain.
///
/// A wildcard `*.example.com` (base = `example.com`) matches:
/// - `example.com` (the base domain itself)
/// - `sub.example.com`, `a.b.example.com` (any subdomain)
///
/// It does NOT match:
/// - `notexample.com` (different domain that happens to end with same chars)
/// - `1example.com` (no dot separator before the base)
///
/// The `wildcard_base` must be pre-lowercased at parse time (see
/// `classify_exclusion_entries`). Only the `domain` is lowercased here.
pub fn matches_wildcard(domain: &str, wildcard_base: &str) -> bool {
    debug_assert!(
        wildcard_base == wildcard_base.to_lowercase(),
        "wildcard_base must be pre-lowercased, got: {wildcard_base}"
    );
    let d = domain.to_lowercase();
    if d == wildcard_base {
        return true;
    }
    d.len() > wildcard_base.len() + 1
        && d.as_bytes()[d.len() - wildcard_base.len() - 1] == b'.'
        && d.ends_with(wildcard_base)
}

/// Classifies a single exclusion list entry.
#[derive(Debug, PartialEq)]
pub(crate) enum ExclusionEntry {
    /// A CIDR entry (explicit like 10.0.0.0/8, or bare IP normalized to /32 or /128).
    Cidr { network: IpNet, original_text: String, comment: String },
    Domain { domain: String, comment: String },
    Wildcard { pattern: String, base: String, comment: String },
}

/// Classifies exclusion list content into typed entries.
///
/// Skips blank lines and comment lines. Strips inline comments.
/// Tries IP parse first, then wildcard (`*.`), then domain name.
/// Returns an error with line number for invalid entries.
pub(crate) fn classify_exclusion_entries(content: &str) -> Result<Vec<ExclusionEntry>, String> {
    let mut entries = Vec::new();

    for (i, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();

        if line.is_empty() {
            continue;
        }

        if line.starts_with('#') {
            continue;
        }

        // Strip inline comments and capture comment text.
        let (text, comment) = match line.find('#') {
            Some(pos) => {
                let entry = line[..pos].trim();
                let raw_comment = line[pos + 1..].trim();
                let comment = if raw_comment.is_empty() {
                    String::new()
                } else {
                    raw_comment.to_string()
                };
                (entry, comment)
            }
            None => (line, String::new()),
        };

        if text.is_empty() {
            continue;
        }

        // Try bare IP parse first; normalize to host-prefix CIDR.
        if let Ok(addr) = text.parse::<IpAddr>() {
            let prefix_len = match addr { IpAddr::V4(_) => 32, IpAddr::V6(_) => 128 };
            let network = IpNet::new(addr, prefix_len).unwrap();
            entries.push(ExclusionEntry::Cidr { network, original_text: text.to_string(), comment });
            continue;
        }

        // Check for wildcard pattern.
        if let Some(base) = text.strip_prefix("*.") {
            let base = base.trim();
            validate_domain(base).map_err(|e| {
                format!(
                    "invalid wildcard pattern on line {} of exclusion list: '{}' — {}",
                    i + 1,
                    text,
                    e,
                )
            })?;
            entries.push(ExclusionEntry::Wildcard {
                pattern: text.to_string(),
                base: base.to_lowercase(),
                comment,
            });
            continue;
        }

        // Try CIDR parse (contains a slash).
        if text.contains('/') {
            let net: IpNet = text.parse().map_err(|e| {
                format!("invalid CIDR entry on line {} of exclusion list: '{}' — {e}", i + 1, text)
            })?;
            // Reject host bits set.
            if net.addr() != net.network() {
                let suggested = IpNet::new(net.network(), net.prefix_len()).unwrap();
                return Err(format!(
                    "invalid CIDR entry on line {} of exclusion list: '{}' — host bits must be zero; did you mean {}?",
                    i + 1, text, suggested,
                ));
            }
            entries.push(ExclusionEntry::Cidr { network: net, original_text: text.to_string(), comment });
            continue;
        }

        // Try as domain name.
        validate_domain(text).map_err(|e| {
            format!(
                "invalid entry on line {} of exclusion list: '{}' — {}",
                i + 1,
                text,
                e,
            )
        })?;
        entries.push(ExclusionEntry::Domain { domain: text.to_string(), comment });
    }

    Ok(entries)
}

/// Parses an exclusion list file, resolving domain entries to IPs.
///
/// Returns an `ExclusionConfig` with CIDR entries and wildcard patterns.
/// Errors on I/O failure, invalid entries, or unresolvable domains.
///
/// Entry handling:
/// - CIDR / bare-IP entries are pushed onto `cidr_entries` as `CidrEntry`
///   values preserving the original text and inline comment.
/// - Wildcard entries are stored in `wildcards` as `(pattern, base, comment)`
///   triples.
/// - Domain entries are resolved via DNS; each resolved IP is pushed onto
///   `cidr_entries` as a host-prefix `CidrEntry` (`/32` for IPv4, `/128`
///   for IPv6) with `original_text` set to the domain name.
///
/// First-entry-wins: `find_cidr_match` returns the first matching entry
/// in file order.
pub async fn parse_exclusion_file_async(
    path: &Path,
    resolver: &Resolver<TokioConnectionProvider>,
    metrics: &Arc<Metrics>,
) -> Result<ExclusionConfig, String> {
    let content = tokio::fs::read_to_string(path).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("exclusion list file not found: '{}'", path.display())
        } else {
            format!(
                "cannot read exclusion list file: '{}' — {}",
                path.display(),
                e,
            )
        }
    })?;

    let entries = classify_exclusion_entries(&content)?;

    let mut config = ExclusionConfig::empty();
    for entry in entries {
        match entry {
            ExclusionEntry::Cidr { network, original_text, comment } => {
                config.cidr_entries.push(CidrEntry { network, original_text, comment });
            }
            ExclusionEntry::Wildcard { pattern, base, comment } => {
                config.wildcards.push((pattern, base, comment));
            }
            ExclusionEntry::Domain { domain, comment } => {
                let result =
                    crate::resolver::resolve_domain_with_retry(&domain, resolver, &crate::resolver::RetryPolicy::default())
                        .await
                        .map_err(|e| {
                            metrics.add_exclusion_error(&e);
                            format!("failed to resolve exclusion domain '{domain}' — {e}")
                        })?;
                for ip in &result.ipv4_addresses {
                    let addr = IpAddr::V4(*ip);
                    let prefix_len = 32;
                    let network = IpNet::new(addr, prefix_len).unwrap();
                    config.cidr_entries.push(CidrEntry {
                        network,
                        original_text: domain.clone(),
                        comment: comment.clone(),
                    });
                }
                for ip in &result.ipv6_addresses {
                    let addr = IpAddr::V6(*ip);
                    let prefix_len = 128;
                    let network = IpNet::new(addr, prefix_len).unwrap();
                    config.cidr_entries.push(CidrEntry {
                        network,
                        original_text: domain.clone(),
                        comment: comment.clone(),
                    });
                }
                tracing::debug!(
                    "resolved exclusion domain '{domain}' → {} IPs",
                    result.ipv4_addresses.len() + result.ipv6_addresses.len(),
                );
            }
        }
    }

    tracing::info!(
        "loaded exclusion list: {} CIDR entries, {} wildcard patterns",
        config.cidr_entries.len(),
        config.wildcards.len(),
    );
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ipnet::IpNet;
    use proptest::prelude::*;
    use proptest::collection::hash_set;

    fn test_resolver() -> Resolver<TokioConnectionProvider> {
        crate::resolver::build_resolver().expect("failed to build test resolver")
    }

    fn arb_ip_addr() -> impl Strategy<Value = IpAddr> {
        prop_oneof![
            any::<u32>().prop_map(|v| IpAddr::V4(Ipv4Addr::from(v))),
            any::<u128>().prop_map(|v| IpAddr::V6(Ipv6Addr::from(v))),
        ]
    }

    /// Generates a random comment line (starts with optional whitespace then `#`).
    fn arb_comment_line() -> impl Strategy<Value = String> {
        ("[[:space:]]{0,4}#[a-zA-Z0-9 ]{0,30}").prop_map(|s| s)
    }

    /// Generates a blank or whitespace-only line.
    fn arb_blank_line() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(String::new()),
            proptest::string::string_regex(" {1,8}").unwrap().boxed(),
            proptest::string::string_regex("\t{1,4}").unwrap().boxed(),
        ]
    }

    /// Generates an inline comment suffix to append after an IP.
    fn arb_inline_comment() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(String::new()),
            "[a-zA-Z0-9 ]{1,20}".prop_map(|text| format!(" # {text}")),
        ]
    }

    // Feature: ip-exclusion-list, Property 2: Comment and noise resilience
    // Validates: Requirements 2.2, 2.3, 2.4, 2.6
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_comment_and_noise_resilience(
            ips in hash_set(arb_ip_addr(), 0..=20),
            noise_lines in proptest::collection::vec(
                prop_oneof![arb_comment_line(), arb_blank_line()],
                0..=10,
            ),
            inline_flags in proptest::collection::vec(arb_inline_comment(), 20),
        ) {
            // Build file content: IP lines (with optional inline comments)
            // interleaved with noise (comment lines and blank lines).
            let mut lines: Vec<String> = Vec::new();

            // Add IP lines, each paired with an inline comment from the
            // pre-generated vec (which is always large enough).
            for (ip, inline) in ips.iter().zip(inline_flags.iter()) {
                lines.push(format!("{ip}{inline}"));
            }

            // Interleave noise lines at various positions.
            for (i, noise) in noise_lines.iter().enumerate() {
                let pos = if lines.is_empty() { 0 } else { i % (lines.len() + 1) };
                lines.insert(pos, noise.clone());
            }

            let content = lines.join("\n");
            let entries = classify_exclusion_entries(&content).unwrap();

            // Every entry should be a Cidr (bare IP normalized to host prefix).
            let parsed: HashSet<IpAddr> = entries
                .iter()
                .map(|e| match e {
                    ExclusionEntry::Cidr { network, .. } => network.addr(),
                    other => panic!("expected Cidr entry, got {other:?}"),
                })
                .collect();

            prop_assert_eq!(parsed, ips);
        }
    }

    /// Generates a string that is not a valid IP, not a valid domain, not a
    /// wildcard, and not a CIDR — so `classify_exclusion_entries` must reject it.
    fn arb_invalid_entry() -> impl Strategy<Value = String> {
        prop_oneof![
            // Special-character strings (invalid domain chars).
            "[!@$%^&*()+=]{2,10}",
            // Partial / malformed IPv4 with trailing dot (invalid domain: empty label).
            Just("192.168.1.".to_string()),
            // Labels starting with hyphen.
            Just("-bad.example".to_string()),
            // Labels ending with hyphen.
            Just("bad-.example".to_string()),
            // Consecutive dots (empty label).
            Just("bad..example".to_string()),
            // Leading dot.
            Just(".example.com".to_string()),
            // Triple-colon IPv6-like string (invalid IP, invalid domain due to colon).
            Just(":::1".to_string()),
            // Invalid IPv6 with out-of-range hex group (invalid IP, invalid domain due to colon).
            Just("gggg::1".to_string()),
        ]
        .prop_filter(
            "must not parse as a valid IP and must not start with #",
            |s| s.parse::<IpAddr>().is_err() && !s.trim_start().starts_with('#'),
        )
    }

    // Feature: ip-exclusion-list, Property 3: Invalid entry rejection
    // Validates: Requirements 2.5
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_invalid_entry_rejection(
            invalid in arb_invalid_entry(),
        ) {
            let content = format!("{invalid}\n");
            let result = classify_exclusion_entries(&content);
            prop_assert!(
                result.is_err(),
                "expected Err for invalid entry '{invalid}', got Ok({result:?})",
            );
        }
    }

    // --- Unit tests for exclusion parsing (Task 1.6) ---
    // Validates: Requirements 2.1, 2.2, 2.3, 2.4, 2.5, 2.6

    #[test]
    fn test_parse_valid_file() {
        let content = "192.168.1.1\n10.0.0.1\n::1\n2001:db8::1\n";
        let entries = classify_exclusion_entries(content).unwrap();
        assert_eq!(entries.len(), 4);
        let addrs: HashSet<IpAddr> = entries
            .iter()
            .map(|e| match e {
                ExclusionEntry::Cidr { network, .. } => network.addr(),
                other => panic!("expected Cidr, got {other:?}"),
            })
            .collect();
        assert!(addrs.contains(&"192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(addrs.contains(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(addrs.contains(&"::1".parse::<IpAddr>().unwrap()));
        assert!(addrs.contains(&"2001:db8::1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_parse_comment_only_file() {
        let content = "# this is a comment\n# another comment\n  # indented comment\n";
        let entries = classify_exclusion_entries(content).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn test_parse_inline_comments() {
        let content = "192.168.1.1 # home router\n10.0.0.1 # gateway\n::1 # loopback\n";
        let entries = classify_exclusion_entries(content).unwrap();
        assert_eq!(entries.len(), 3);
        let addrs: HashSet<IpAddr> = entries
            .iter()
            .map(|e| match e {
                ExclusionEntry::Cidr { network, .. } => network.addr(),
                other => panic!("expected Cidr, got {other:?}"),
            })
            .collect();
        assert!(addrs.contains(&"192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(addrs.contains(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(addrs.contains(&"::1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_parse_invalid_entry_error_with_line_number() {
        let content = "192.168.1.1\n-not-valid\n10.0.0.1\n";
        let err = classify_exclusion_entries(content).unwrap_err();
        assert!(
            err.contains("line 2"),
            "error should mention line 2, got: {err}",
        );
        assert!(
            err.contains("-not-valid"),
            "error should mention the invalid text, got: {err}",
        );
    }

    #[test]
    fn test_parse_empty_file() {
        let entries = classify_exclusion_entries("").unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn test_parse_whitespace_trimming() {
        let content = "  192.168.1.1  \n\t10.0.0.1\t\n  ::1  \n";
        let entries = classify_exclusion_entries(content).unwrap();
        assert_eq!(entries.len(), 3);
        let addrs: HashSet<IpAddr> = entries
            .iter()
            .map(|e| match e {
                ExclusionEntry::Cidr { network, .. } => network.addr(),
                other => panic!("expected Cidr, got {other:?}"),
            })
            .collect();
        assert!(addrs.contains(&"192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(addrs.contains(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(addrs.contains(&"::1".parse::<IpAddr>().unwrap()));
    }

    // ---------------------------------------------------------------
    // Generators for domain-support tests
    // ---------------------------------------------------------------

    /// Generates a valid DNS label (1–10 alphanumeric chars, no leading/trailing hyphen).
    fn arb_label() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9]{0,8}[a-z0-9]"
    }

    /// Generates a valid domain name with 2–4 labels.
    fn arb_domain() -> impl Strategy<Value = String> {
        proptest::collection::vec(arb_label(), 2..=4)
            .prop_map(|labels| labels.join("."))
    }

    // ---------------------------------------------------------------
    // Task 1.4 — Property 1: Entry classification
    // Feature: exclusion-list-domain-support, Property 1: Entry classification
    // Validates: Requirements 1.5, 2.1
    // ---------------------------------------------------------------
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_entry_classification(
            ip in arb_ip_addr(),
            domain in arb_domain(),
            wildcard_base in arb_domain(),
        ) {
            // IP entry — bare IPs are normalized to host-prefix CIDR.
            let ip_content = format!("{ip}\n");
            let entries = classify_exclusion_entries(&ip_content).unwrap();
            prop_assert_eq!(entries.len(), 1);
            let expected_prefix = match ip { IpAddr::V4(_) => 32, IpAddr::V6(_) => 128 };
            let expected_net = IpNet::new(ip, expected_prefix).unwrap();
            prop_assert!(
                matches!(
                    &entries[0],
                    ExclusionEntry::Cidr { network, original_text, comment }
                        if *network == expected_net
                            && *original_text == ip.to_string()
                            && comment.is_empty()
                ),
                "expected Cidr {{ network: {expected_net}, .. }}, got {:?}", entries[0],
            );

            // Wildcard entry
            let wc_content = format!("*.{wildcard_base}\n");
            let entries = classify_exclusion_entries(&wc_content).unwrap();
            prop_assert_eq!(entries.len(), 1);
            prop_assert!(
                matches!(
                    &entries[0],
                    ExclusionEntry::Wildcard { base, comment, .. }
                        if *base == wildcard_base && comment.is_empty()
                ),
                "expected Wildcard with base '{wildcard_base}' and empty comment, got {:?}",
                entries[0],
            );

            // Domain entry (filter out strings that happen to parse as IPs)
            if domain.parse::<IpAddr>().is_err() {
                let dom_content = format!("{domain}\n");
                let entries = classify_exclusion_entries(&dom_content).unwrap();
                prop_assert_eq!(entries.len(), 1);
                prop_assert!(
                    matches!(&entries[0], ExclusionEntry::Domain { domain: d, comment: c } if *d == domain && c.is_empty()),
                    "expected Domain('{domain}', \"\"), got {:?}", entries[0],
                );
            }
        }
    }

    // ---------------------------------------------------------------
    // Task 1.5 — Property 2: Wildcard matching
    // Feature: exclusion-list-domain-support, Property 2: Wildcard matching
    // Validates: Requirements 2.3, 2.4, 2.5
    // ---------------------------------------------------------------
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_wildcard_matching(
            base in arb_domain(),
            prefix in arb_label(),
        ) {
            // Base domain itself matches.
            prop_assert!(
                matches_wildcard(&base, &base),
                "base domain '{}' should match itself", base,
            );

            // Subdomain matches.
            let subdomain = format!("{prefix}.{base}");
            prop_assert!(
                matches_wildcard(&subdomain, &base),
                "subdomain '{}' should match base '{}'", subdomain, base,
            );

            // Non-subdomain (prefix glued without dot) must NOT match.
            let non_sub = format!("{prefix}{base}");
            prop_assert!(
                !matches_wildcard(&non_sub, &base),
                "non-subdomain '{}' should NOT match base '{}'", non_sub, base,
            );
        }
    }

    // ---------------------------------------------------------------
    // Task 1.7 — Property 8: Invalid wildcard base rejection
    // Feature: exclusion-list-domain-support, Property 8: Invalid wildcard base rejection
    // Validates: Requirements 2.7
    // ---------------------------------------------------------------

    /// Generates strings that are NOT valid domain names.
    fn arb_invalid_domain() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("".to_string()),
            Just("-start.com".to_string()),
            Just("end-.com".to_string()),
            Just(".leading-dot.com".to_string()),
            Just("double..dot.com".to_string()),
            Just("bad!char.com".to_string()),
            Just("under_score.com".to_string()),
            Just("space domain.com".to_string()),
            "[!@$%^&()+=]{2,10}",
        ]
        .prop_filter("must not be a valid domain", |s| {
            crate::resolver::validate_domain(s).is_err()
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_invalid_wildcard_base_rejection(
            invalid_base in arb_invalid_domain(),
        ) {
            let content = format!("*.{invalid_base}\n");
            let result = classify_exclusion_entries(&content);
            prop_assert!(
                result.is_err(),
                "expected Err for invalid wildcard base '{}', got Ok({:?})",
                invalid_base,
                result.unwrap(),
            );
        }
    }

    // ---------------------------------------------------------------
    // Task 1.8 — Unit tests for ExclusionConfig, matches_wildcard,
    //            and classify_exclusion_entries
    // ---------------------------------------------------------------

    #[test]
    fn test_exclusion_config_empty() {
        let cfg = ExclusionConfig::empty();
        assert!(cfg.cidr_entries.is_empty());
        assert!(cfg.wildcards.is_empty());
        assert!(cfg.is_empty());
    }

    #[test]
    fn test_exclusion_config_is_empty_false() {
        let mut cfg = ExclusionConfig::empty();
        cfg.cidr_entries.push(CidrEntry {
            network: IpNet::new("1.2.3.4".parse::<IpAddr>().unwrap(), 32).unwrap(),
            original_text: "1.2.3.4".into(),
            comment: String::new(),
        });
        assert!(!cfg.is_empty());
    }

    #[test]
    fn test_matches_wildcard_base_domain() {
        assert!(matches_wildcard("example.com", "example.com"));
    }

    #[test]
    fn test_matches_wildcard_subdomain() {
        assert!(matches_wildcard("sub.example.com", "example.com"));
    }

    #[test]
    fn test_matches_wildcard_nested_subdomain() {
        assert!(matches_wildcard("a.b.example.com", "example.com"));
    }

    #[test]
    fn test_matches_wildcard_not_subdomain() {
        assert!(!matches_wildcard("notexample.com", "example.com"));
    }

    #[test]
    fn test_matches_wildcard_prefix_no_dot() {
        assert!(!matches_wildcard("1example.com", "example.com"));
    }

    #[test]
    fn test_matches_wildcard_case_insensitive() {
        // Bases are pre-lowercased at parse time; only the domain is lowered.
        assert!(matches_wildcard("SUB.Example.COM", "example.com"));
        assert!(matches_wildcard("Example.COM", "example.com"));
    }

    #[test]
    fn test_classify_ip_entry() {
        let entries = classify_exclusion_entries("192.168.1.1\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            ExclusionEntry::Cidr {
                network: IpNet::new("192.168.1.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
                original_text: "192.168.1.1".into(),
                comment: String::new(),
            },
        );
    }

    #[test]
    fn test_classify_ipv6_entry() {
        let entries = classify_exclusion_entries("::1\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            ExclusionEntry::Cidr {
                network: IpNet::new("::1".parse::<IpAddr>().unwrap(), 128).unwrap(),
                original_text: "::1".into(),
                comment: String::new(),
            },
        );
    }

    #[test]
    fn test_classify_domain_entry() {
        let entries = classify_exclusion_entries("example.com\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], ExclusionEntry::Domain { domain: "example.com".into(), comment: String::new() });
    }

    #[test]
    fn test_classify_wildcard_entry() {
        let entries = classify_exclusion_entries("*.example.com\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            ExclusionEntry::Wildcard {
                pattern: "*.example.com".into(),
                base: "example.com".into(),
                comment: String::new(),
            },
        );
    }

    #[test]
    fn test_classify_mixed_entries() {
        let content = "10.0.0.1\nexample.com\n*.test.org\n::1\n";
        let entries = classify_exclusion_entries(content).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries[0],
            ExclusionEntry::Cidr {
                network: IpNet::new("10.0.0.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
                original_text: "10.0.0.1".into(),
                comment: String::new(),
            },
        );
        assert_eq!(entries[1], ExclusionEntry::Domain { domain: "example.com".into(), comment: String::new() });
        assert_eq!(
            entries[2],
            ExclusionEntry::Wildcard {
                pattern: "*.test.org".into(),
                base: "test.org".into(),
                comment: String::new(),
            },
        );
        assert_eq!(
            entries[3],
            ExclusionEntry::Cidr {
                network: IpNet::new("::1".parse::<IpAddr>().unwrap(), 128).unwrap(),
                original_text: "::1".into(),
                comment: String::new(),
            },
        );
    }

    #[test]
    fn test_classify_skips_comments_and_blanks() {
        let content = "# comment\n\n  \n192.168.1.1 # inline\n";
        let entries = classify_exclusion_entries(content).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            ExclusionEntry::Cidr {
                network: IpNet::new("192.168.1.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
                original_text: "192.168.1.1".into(),
                comment: "inline".into(),
            },
        );
    }

    #[test]
    fn test_classify_ip_with_comment() {
        let entries = classify_exclusion_entries("10.0.0.1 # CDN provider\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            ExclusionEntry::Cidr {
                network: IpNet::new("10.0.0.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
                original_text: "10.0.0.1".into(),
                comment: "CDN provider".into(),
            },
        );
    }

    #[test]
    fn test_classify_wildcard_with_comment() {
        let entries = classify_exclusion_entries("*.ads.com # ad network\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            ExclusionEntry::Wildcard {
                pattern: "*.ads.com".into(),
                base: "ads.com".into(),
                comment: "ad network".into(),
            },
        );
    }

    #[test]
    fn test_classify_entry_with_hash_whitespace_only() {
        let entries = classify_exclusion_entries("10.0.0.1 #   \n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            ExclusionEntry::Cidr {
                network: IpNet::new("10.0.0.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
                original_text: "10.0.0.1".into(),
                comment: String::new(),
            },
        );
    }

    #[test]
    fn test_classify_invalid_entry_error_with_line_number() {
        let content = "10.0.0.1\nbad!entry\n";
        let err = classify_exclusion_entries(content).unwrap_err();
        assert!(err.contains("line 2"), "error should mention line 2, got: {err}");
        assert!(err.contains("bad!entry"), "error should mention the invalid text, got: {err}");
    }

    #[test]
    fn test_classify_invalid_wildcard_base_error() {
        let content = "*.-invalid.com\n";
        let err = classify_exclusion_entries(content).unwrap_err();
        assert!(err.contains("line 1"), "error should mention line 1, got: {err}");
        assert!(err.contains("wildcard"), "error should mention wildcard, got: {err}");
    }

    // ---------------------------------------------------------------
    // Task 3.3 — Unit tests for async parse_exclusion_file
    // Validates: Requirements 1.1, 1.2, 1.3, 1.6, 5.1, 5.2
    // ---------------------------------------------------------------

    /// Helper: writes `content` to a temporary file and returns its path.
    fn write_temp_exclusion_file(name: &str, content: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("blocklist_dns_resolver_test_{name}"));
        std::fs::write(&path, content).expect("failed to write temp file");
        path
    }

    #[tokio::test]
    async fn test_async_parse_ip_only_backward_compat() {
        let path = write_temp_exclusion_file(
            "ip_only_async",
            "192.168.1.1\n10.0.0.1\n::1\n2001:db8::1\n",
        );
        let resolver = test_resolver();
        let config = parse_exclusion_file_async(&path, &resolver, &Arc::new(Metrics::new())).await.unwrap();

        assert_eq!(config.cidr_entries.len(), 4);
        assert!(config.wildcards.is_empty());

        assert_eq!(config.cidr_entries[0], CidrEntry {
            network: IpNet::new("192.168.1.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
            original_text: "192.168.1.1".into(),
            comment: String::new(),
        });
        assert_eq!(config.cidr_entries[1], CidrEntry {
            network: IpNet::new("10.0.0.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
            original_text: "10.0.0.1".into(),
            comment: String::new(),
        });
        assert_eq!(config.cidr_entries[2], CidrEntry {
            network: IpNet::new("::1".parse::<IpAddr>().unwrap(), 128).unwrap(),
            original_text: "::1".into(),
            comment: String::new(),
        });
        assert_eq!(config.cidr_entries[3], CidrEntry {
            network: IpNet::new("2001:db8::1".parse::<IpAddr>().unwrap(), 128).unwrap(),
            original_text: "2001:db8::1".into(),
            comment: String::new(),
        });

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn test_async_parse_wildcard_entries() {
        let path = write_temp_exclusion_file(
            "wildcard_async",
            "*.example.com\n*.test.org\n",
        );
        let resolver = test_resolver();
        let config = parse_exclusion_file_async(&path, &resolver, &Arc::new(Metrics::new())).await.unwrap();

        assert!(config.cidr_entries.is_empty());
        assert_eq!(config.wildcards.len(), 2);
        assert_eq!(
            config.wildcards[0],
            ("*.example.com".to_string(), "example.com".to_string(), String::new()),
        );
        assert_eq!(
            config.wildcards[1],
            ("*.test.org".to_string(), "test.org".to_string(), String::new()),
        );

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn test_async_parse_mixed_ip_and_wildcard() {
        let path = write_temp_exclusion_file(
            "mixed_ip_wc_async",
            "10.0.0.1\n# a comment\n*.example.com\n::1\n",
        );
        let resolver = test_resolver();
        let config = parse_exclusion_file_async(&path, &resolver, &Arc::new(Metrics::new())).await.unwrap();

        assert_eq!(config.cidr_entries.len(), 2);
        assert_eq!(config.wildcards.len(), 1);

        assert_eq!(config.cidr_entries[0], CidrEntry {
            network: IpNet::new("10.0.0.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
            original_text: "10.0.0.1".into(),
            comment: String::new(),
        });
        assert_eq!(config.cidr_entries[1], CidrEntry {
            network: IpNet::new("::1".parse::<IpAddr>().unwrap(), 128).unwrap(),
            original_text: "::1".into(),
            comment: String::new(),
        });
        assert_eq!(
            config.wildcards[0],
            ("*.example.com".to_string(), "example.com".to_string(), String::new()),
        );

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn test_async_parse_invalid_entry_error() {
        let path = write_temp_exclusion_file(
            "invalid_async",
            "10.0.0.1\nbad!entry\n",
        );
        let resolver = test_resolver();
        let err = parse_exclusion_file_async(&path, &resolver, &Arc::new(Metrics::new())).await.unwrap_err();
        assert!(err.contains("line 2"), "error should mention line 2, got: {err}");
        assert!(err.contains("bad!entry"), "error should mention the invalid text, got: {err}");

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn test_async_parse_file_not_found() {
        let path = std::path::PathBuf::from("/tmp/blocklist_dns_resolver_test_nonexistent_file_xyz");
        let resolver = test_resolver();
        let err = parse_exclusion_file_async(&path, &resolver, &Arc::new(Metrics::new())).await.unwrap_err();
        assert!(
            err.contains("not found"),
            "error should mention 'not found', got: {err}",
        );
    }

    #[tokio::test]
    async fn test_async_parse_first_entry_wins_for_duplicate_ips() {
        let path = write_temp_exclusion_file(
            "dup_ip_async",
            "192.168.1.1\n192.168.1.1\n",
        );
        let resolver = test_resolver();
        let config = parse_exclusion_file_async(&path, &resolver, &Arc::new(Metrics::new())).await.unwrap();

        // With Vec, both entries are stored (no dedup).
        assert_eq!(config.cidr_entries.len(), 2);
        let expected = CidrEntry {
            network: IpNet::new("192.168.1.1".parse::<IpAddr>().unwrap(), 32).unwrap(),
            original_text: "192.168.1.1".into(),
            comment: String::new(),
        };
        assert_eq!(config.cidr_entries[0], expected);
        assert_eq!(config.cidr_entries[1], expected);

        // find_cidr_match returns the first entry (first-entry-wins).
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        let matched = config.find_cidr_match(ip).unwrap();
        assert_eq!(matched, &config.cidr_entries[0]);

        std::fs::remove_file(&path).ok();
    }

    // ---------------------------------------------------------------
    // Task 10 — Generators for CIDR property tests
    // ---------------------------------------------------------------

    /// Generates a valid IPv4 CIDR network (host bits zeroed).
    fn arb_ipv4_net() -> impl Strategy<Value = ipnet::Ipv4Net> {
        (any::<u32>(), 0u8..=32).prop_map(|(bits, prefix)| {
            let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
            let network_bits = bits & mask;
            let addr = Ipv4Addr::from(network_bits);
            ipnet::Ipv4Net::new(addr, prefix).unwrap()
        })
    }

    /// Generates a valid IPv6 CIDR network (host bits zeroed).
    fn arb_ipv6_net() -> impl Strategy<Value = ipnet::Ipv6Net> {
        (any::<u128>(), 0u8..=128).prop_map(|(bits, prefix)| {
            let mask = if prefix == 0 { 0u128 } else { !0u128 << (128 - prefix) };
            let network_bits = bits & mask;
            let addr = Ipv6Addr::from(network_bits);
            ipnet::Ipv6Net::new(addr, prefix).unwrap()
        })
    }

    /// Generates a valid IpNet (either IPv4 or IPv6).
    fn arb_ip_net() -> impl Strategy<Value = IpNet> {
        prop_oneof![
            arb_ipv4_net().prop_map(IpNet::V4),
            arb_ipv6_net().prop_map(IpNet::V6),
        ]
    }

    /// Generates a CIDR string with host bits intentionally set (for Property 4).
    fn arb_cidr_with_host_bits() -> impl Strategy<Value = (String, IpNet)> {
        prop_oneof![
            (any::<u32>(), 1u8..=31).prop_filter_map(
                "host bits must be non-zero",
                |(bits, prefix)| {
                    let mask = !0u32 << (32 - prefix);
                    let host_bits = bits & !mask;
                    if host_bits == 0 { return None; }
                    let addr = Ipv4Addr::from(bits);
                    let network_addr = Ipv4Addr::from(bits & mask);
                    let suggested = ipnet::Ipv4Net::new(network_addr, prefix).unwrap();
                    Some((format!("{addr}/{prefix}"), IpNet::V4(suggested)))
                },
            ),
            (any::<u128>(), 1u8..=127).prop_filter_map(
                "host bits must be non-zero",
                |(bits, prefix)| {
                    let mask = !0u128 << (128 - prefix);
                    let host_bits = bits & !mask;
                    if host_bits == 0 { return None; }
                    let addr = Ipv6Addr::from(bits);
                    let network_addr = Ipv6Addr::from(bits & mask);
                    let suggested = ipnet::Ipv6Net::new(network_addr, prefix).unwrap();
                    Some((format!("{addr}/{prefix}"), IpNet::V6(suggested)))
                },
            ),
        ]
    }

    /// Generates a random inline comment string (at least one non-whitespace char,
    /// no leading/trailing spaces — matching what the parser preserves after trimming).
    /// Allows internal spaces to cover multi-word comments like "CDN provider".
    fn arb_comment_text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9]([a-zA-Z0-9 ]{0,18}[a-zA-Z0-9])?"
    }

    // ---------------------------------------------------------------
    // Task 10.1 — Property 1: CIDR parsing correctness
    // Feature: ip-network-mask-exclusion, Property 1: CIDR parsing correctness
    // Validates: Requirements 1.1, 1.2
    // ---------------------------------------------------------------
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_cidr_parsing_correctness(net in arb_ip_net()) {
            let cidr_str = format!("{net}\n");
            let entries = classify_exclusion_entries(&cidr_str).unwrap();
            prop_assert_eq!(entries.len(), 1);
            match &entries[0] {
                ExclusionEntry::Cidr { network, .. } => {
                    prop_assert_eq!(*network, net);
                }
                other => prop_assert!(false, "expected Cidr, got {other:?}"),
            }
        }
    }

    // ---------------------------------------------------------------
    // Task 10.2 — Property 2: Bare IP normalization
    // Feature: ip-network-mask-exclusion, Property 2: Bare IP normalization
    // Validates: Requirements 2.1, 2.2, 2.3, 2.4
    // ---------------------------------------------------------------
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_bare_ip_normalization(ip in arb_ip_addr()) {
            let content = format!("{ip}\n");
            let entries = classify_exclusion_entries(&content).unwrap();
            prop_assert_eq!(entries.len(), 1);
            let expected_prefix = match ip { IpAddr::V4(_) => 32, IpAddr::V6(_) => 128 };
            match &entries[0] {
                ExclusionEntry::Cidr { network, .. } => {
                    prop_assert_eq!(network.addr(), ip);
                    prop_assert_eq!(network.prefix_len(), expected_prefix);
                }
                other => prop_assert!(false, "expected Cidr, got {other:?}"),
            }
        }
    }

    // ---------------------------------------------------------------
    // Task 10.3 — Property 3: Parse fidelity — original text and comment preservation
    // Feature: ip-network-mask-exclusion, Property 3: Parse fidelity — original text and comment preservation
    // Validates: Requirements 2.5, 1.4, 4.3
    // ---------------------------------------------------------------
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_original_text_and_comment_preservation(
            net in arb_ip_net(),
            comment in arb_comment_text(),
        ) {
            // Test with CIDR notation + inline comment.
            let cidr_text = format!("{net}");
            let line = format!("{cidr_text} # {comment}\n");
            let entries = classify_exclusion_entries(&line).unwrap();
            prop_assert_eq!(entries.len(), 1);
            match &entries[0] {
                ExclusionEntry::Cidr { original_text, comment: c, .. } => {
                    prop_assert_eq!(original_text, &cidr_text);
                    prop_assert_eq!(c, &comment);
                }
                other => prop_assert!(false, "expected Cidr, got {other:?}"),
            }

            // Test with bare IP + inline comment.
            let ip = net.addr();
            let ip_text = format!("{ip}");
            let line = format!("{ip_text} # {comment}\n");
            let entries = classify_exclusion_entries(&line).unwrap();
            prop_assert_eq!(entries.len(), 1);
            match &entries[0] {
                ExclusionEntry::Cidr { original_text, comment: c, .. } => {
                    prop_assert_eq!(original_text, &ip_text);
                    prop_assert_eq!(c, &comment);
                }
                other => prop_assert!(false, "expected Cidr, got {other:?}"),
            }
        }
    }

    // ---------------------------------------------------------------
    // Task 10.4 — Property 4: Host bits rejection with correct suggestion
    // Feature: ip-network-mask-exclusion, Property 4: Host bits rejection with correct suggestion
    // Validates: Requirements 1.3
    // ---------------------------------------------------------------
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_host_bits_rejection(
            (cidr_str, suggested_net) in arb_cidr_with_host_bits(),
        ) {
            let content = format!("{cidr_str}\n");
            let result = classify_exclusion_entries(&content);
            prop_assert!(result.is_err(), "expected Err for '{cidr_str}', got Ok({result:?})");
            let err = result.unwrap_err();
            prop_assert!(
                err.contains("host bits must be zero"),
                "error should mention host bits, got: {err}",
            );
            let suggested_str = format!("{suggested_net}");
            prop_assert!(
                err.contains(&suggested_str),
                "error should suggest '{suggested_str}', got: {err}",
            );
        }
    }

    // ---------------------------------------------------------------
    // Task 10.5 — Property 5: CIDR containment correctness
    // Feature: ip-network-mask-exclusion, Property 5: CIDR containment correctness
    // Validates: Requirements 3.1, 3.2, 3.3, 3.5
    // ---------------------------------------------------------------
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_cidr_containment_correctness(
            net in arb_ip_net(),
            ip_inside_seed in any::<u128>(),
            random_ip in arb_ip_addr(),
        ) {
            let config = ExclusionConfig {
                cidr_entries: vec![CidrEntry {
                    network: net,
                    original_text: format!("{net}"),
                    comment: String::new(),
                }],
                wildcards: Vec::new(),
            };

            // Generate an IP inside the network.
            let ip_inside = match net {
                IpNet::V4(v4) => {
                    let network = u32::from(v4.network());
                    let prefix = v4.prefix_len();
                    let host_bits = 32 - prefix;
                    let host_mask = if host_bits == 32 { !0u32 } else { (1u32 << host_bits) - 1 };
                    let host = (ip_inside_seed as u32) & host_mask;
                    IpAddr::V4(Ipv4Addr::from(network | host))
                }
                IpNet::V6(v6) => {
                    let network = u128::from(v6.network());
                    let prefix = v6.prefix_len();
                    let host_bits = 128 - prefix;
                    let host_mask = if host_bits == 128 { !0u128 } else { (1u128 << host_bits) - 1 };
                    let host = ip_inside_seed & host_mask;
                    IpAddr::V6(Ipv6Addr::from(network | host))
                }
            };

            // IP inside the range must match.
            prop_assert!(
                config.find_cidr_match(ip_inside).is_some(),
                "IP {ip_inside} should match {net}",
            );

            // Random IP: if it's contained, it should match; if not, it shouldn't.
            if net.contains(&random_ip) {
                prop_assert!(
                    config.find_cidr_match(random_ip).is_some(),
                    "IP {random_ip} is in {net} but find_cidr_match returned None",
                );
            } else {
                prop_assert!(
                    config.find_cidr_match(random_ip).is_none(),
                    "IP {random_ip} is NOT in {net} but find_cidr_match returned Some",
                );
            }

            // Cross-family: IPv4 must not match IPv6 entries and vice versa.
            let cross_family_ip: IpAddr = match net {
                IpNet::V4(_) => IpAddr::V6(Ipv6Addr::from(ip_inside_seed)),
                IpNet::V6(_) => IpAddr::V4(Ipv4Addr::from(ip_inside_seed as u32)),
            };
            prop_assert!(
                config.find_cidr_match(cross_family_ip).is_none(),
                "cross-family IP {cross_family_ip} should not match {net}",
            );
        }
    }

    // ---------------------------------------------------------------
    // Task 10.6 — Property 6: First-entry-wins ordering
    // Feature: ip-network-mask-exclusion, Property 6: First-entry-wins ordering
    // Validates: Requirements 3.4, 5.2, 5.3
    // ---------------------------------------------------------------
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_first_entry_wins_ordering(
            base_net in arb_ip_net(),
            extra_count in 1usize..=5,
            ip_seed in any::<u128>(),
        ) {
            // Build overlapping CIDR entries: the base network plus
            // `extra_count` broader networks that contain it.
            let mut cidr_entries = Vec::new();

            // First entry: the base network itself.
            cidr_entries.push(CidrEntry {
                network: base_net,
                original_text: format!("{base_net}"),
                comment: "first".into(),
            });

            // Additional broader entries (shorter prefix = larger range).
            let prefix = base_net.prefix_len();
            for i in 1..=extra_count {
                let broader_prefix = prefix.saturating_sub(i as u8);
                let broader_net = match base_net {
                    IpNet::V4(v4) => {
                        let mask = if broader_prefix == 0 { 0u32 } else { !0u32 << (32 - broader_prefix) };
                        let network_bits = u32::from(v4.network()) & mask;
                        IpNet::V4(ipnet::Ipv4Net::new(Ipv4Addr::from(network_bits), broader_prefix).unwrap())
                    }
                    IpNet::V6(v6) => {
                        let mask = if broader_prefix == 0 { 0u128 } else { !0u128 << (128 - broader_prefix) };
                        let network_bits = u128::from(v6.network()) & mask;
                        IpNet::V6(ipnet::Ipv6Net::new(Ipv6Addr::from(network_bits), broader_prefix).unwrap())
                    }
                };
                cidr_entries.push(CidrEntry {
                    network: broader_net,
                    original_text: format!("{broader_net}"),
                    comment: format!("entry_{}", i + 1),
                });
            }

            let config = ExclusionConfig {
                cidr_entries,
                wildcards: Vec::new(),
            };

            // Generate an IP inside the base network (which is also inside all broader nets).
            let ip_inside = match base_net {
                IpNet::V4(v4) => {
                    let network = u32::from(v4.network());
                    let host_bits = 32 - prefix;
                    let host_mask = if host_bits == 32 { !0u32 } else { (1u32 << host_bits) - 1 };
                    let host = (ip_seed as u32) & host_mask;
                    IpAddr::V4(Ipv4Addr::from(network | host))
                }
                IpNet::V6(v6) => {
                    let network = u128::from(v6.network());
                    let host_bits = 128 - prefix;
                    let host_mask = if host_bits == 128 { !0u128 } else { (1u128 << host_bits) - 1 };
                    let host = ip_seed & host_mask;
                    IpAddr::V6(Ipv6Addr::from(network | host))
                }
            };

            // The first entry should win.
            let matched = config.find_cidr_match(ip_inside);
            prop_assert!(matched.is_some(), "IP {ip_inside} should match at least one entry");
            let matched = matched.unwrap();
            prop_assert_eq!(
                &matched.comment, "first",
                "expected first entry to win for IP {}, but got entry with comment '{}'",
                ip_inside, matched.comment,
            );
        }
    }

    // ---------------------------------------------------------------
    // Task 12.1 — Unit tests for CIDR parsing edge cases
    // Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7
    // ---------------------------------------------------------------

    #[test]
    fn test_cidr_ipv4_prefix_0() {
        let entries = classify_exclusion_entries("0.0.0.0/0\n").unwrap();
        assert_eq!(entries.len(), 1);
        match &entries[0] {
            ExclusionEntry::Cidr { network, .. } => {
                assert_eq!(network.prefix_len(), 0);
            }
            other => panic!("expected Cidr, got {other:?}"),
        }
    }

    #[test]
    fn test_cidr_ipv4_prefix_32() {
        let entries = classify_exclusion_entries("192.168.1.1/32\n").unwrap();
        assert_eq!(entries.len(), 1);
        match &entries[0] {
            ExclusionEntry::Cidr { network, .. } => {
                assert_eq!(network.prefix_len(), 32);
                assert_eq!(network.addr(), "192.168.1.1".parse::<IpAddr>().unwrap());
            }
            other => panic!("expected Cidr, got {other:?}"),
        }
    }

    #[test]
    fn test_cidr_ipv6_prefix_128() {
        let entries = classify_exclusion_entries("::1/128\n").unwrap();
        assert_eq!(entries.len(), 1);
        match &entries[0] {
            ExclusionEntry::Cidr { network, .. } => {
                assert_eq!(network.prefix_len(), 128);
                assert_eq!(network.addr(), "::1".parse::<IpAddr>().unwrap());
            }
            other => panic!("expected Cidr, got {other:?}"),
        }
    }

    #[test]
    fn test_cidr_ipv4_prefix_33_error() {
        let result = classify_exclusion_entries("192.168.1.0/33\n");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("line 1"), "error should mention line 1, got: {err}");
    }

    #[test]
    fn test_cidr_ipv6_prefix_129_error() {
        let result = classify_exclusion_entries("::1/129\n");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("line 1"), "error should mention line 1, got: {err}");
    }

    #[test]
    fn test_cidr_non_numeric_prefix_abc() {
        let result = classify_exclusion_entries("192.168.1.0/abc\n");
        assert!(result.is_err());
    }

    #[test]
    fn test_cidr_non_numeric_prefix_negative() {
        let result = classify_exclusion_entries("192.168.1.0/-1\n");
        assert!(result.is_err());
    }

    #[test]
    fn test_cidr_host_bits_set_error_with_suggestion() {
        let result = classify_exclusion_entries("192.168.1.5/24\n");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("host bits must be zero"),
            "error should mention host bits, got: {err}",
        );
        assert!(
            err.contains("192.168.1.0/24"),
            "error should suggest 192.168.1.0/24, got: {err}",
        );
    }

    #[test]
    fn test_cidr_with_inline_comment() {
        let entries = classify_exclusion_entries("10.0.0.0/8 # private range\n").unwrap();
        assert_eq!(entries.len(), 1);
        match &entries[0] {
            ExclusionEntry::Cidr { network, original_text, comment } => {
                assert_eq!(network.prefix_len(), 8);
                assert_eq!(original_text, "10.0.0.0/8");
                assert_eq!(comment, "private range");
            }
            other => panic!("expected Cidr, got {other:?}"),
        }
    }

    #[test]
    fn test_mixed_cidr_ip_domain_wildcard() {
        let content = "10.0.0.0/8\n192.168.1.1\nexample.com\n*.test.org\n";
        let entries = classify_exclusion_entries(content).unwrap();
        assert_eq!(entries.len(), 4);
        assert!(matches!(&entries[0], ExclusionEntry::Cidr { .. }));
        assert!(matches!(&entries[1], ExclusionEntry::Cidr { .. }));
        assert!(matches!(&entries[2], ExclusionEntry::Domain { .. }));
        assert!(matches!(&entries[3], ExclusionEntry::Wildcard { .. }));
    }

    // ---------------------------------------------------------------
    // Task 12.2 — Unit tests for find_cidr_match
    // Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5
    // ---------------------------------------------------------------

    #[test]
    fn test_find_cidr_match_ipv4_in_range() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "10.0.0.0/8".parse().unwrap(),
                original_text: "10.0.0.0/8".into(),
                comment: String::new(),
            }],
            wildcards: Vec::new(),
        };
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(config.find_cidr_match(ip).is_some());
    }

    #[test]
    fn test_find_cidr_match_ipv4_outside_range() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "10.0.0.0/8".parse().unwrap(),
                original_text: "10.0.0.0/8".into(),
                comment: String::new(),
            }],
            wildcards: Vec::new(),
        };
        let ip: IpAddr = "11.0.0.1".parse().unwrap();
        assert!(config.find_cidr_match(ip).is_none());
    }

    #[test]
    fn test_find_cidr_match_ipv6_in_range() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "2001:db8::/32".parse().unwrap(),
                original_text: "2001:db8::/32".into(),
                comment: String::new(),
            }],
            wildcards: Vec::new(),
        };
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(config.find_cidr_match(ip).is_some());
    }

    #[test]
    fn test_find_cidr_match_ipv6_outside_range() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "2001:db8::/32".parse().unwrap(),
                original_text: "2001:db8::/32".into(),
                comment: String::new(),
            }],
            wildcards: Vec::new(),
        };
        let ip: IpAddr = "2001:db9::1".parse().unwrap();
        assert!(config.find_cidr_match(ip).is_none());
    }

    #[test]
    fn test_find_cidr_match_cross_family_no_match() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "10.0.0.0/8".parse().unwrap(),
                original_text: "10.0.0.0/8".into(),
                comment: String::new(),
            }],
            wildcards: Vec::new(),
        };
        let ipv6: IpAddr = "::1".parse().unwrap();
        assert!(config.find_cidr_match(ipv6).is_none());
    }

    #[test]
    fn test_find_cidr_match_ipv6_does_not_match_ipv4() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "2001:db8::/32".parse().unwrap(),
                original_text: "2001:db8::/32".into(),
                comment: String::new(),
            }],
            wildcards: Vec::new(),
        };
        let ipv4: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(config.find_cidr_match(ipv4).is_none());
    }

    #[test]
    fn test_find_cidr_match_first_entry_wins() {
        let config = ExclusionConfig {
            cidr_entries: vec![
                CidrEntry {
                    network: "10.0.0.0/8".parse().unwrap(),
                    original_text: "10.0.0.0/8".into(),
                    comment: "broad".into(),
                },
                CidrEntry {
                    network: "10.1.0.0/16".parse().unwrap(),
                    original_text: "10.1.0.0/16".into(),
                    comment: "narrow".into(),
                },
            ],
            wildcards: Vec::new(),
        };
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        let matched = config.find_cidr_match(ip).unwrap();
        assert_eq!(matched.comment, "broad");
        assert_eq!(matched.original_text, "10.0.0.0/8");
    }

    #[test]
    fn test_find_cidr_match_no_match_returns_none() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "192.168.0.0/16".parse().unwrap(),
                original_text: "192.168.0.0/16".into(),
                comment: String::new(),
            }],
            wildcards: Vec::new(),
        };
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(config.find_cidr_match(ip).is_none());
    }

    // ---------------------------------------------------------------
    // Task 12.3 — Unit tests for backward compatibility
    // Validates: Requirements 2.3, 2.4, 4.3
    // ---------------------------------------------------------------

    #[test]
    fn test_backward_compat_bare_ips_only() {
        let content = "192.168.1.1\n10.0.0.1\n::1\n";
        let entries = classify_exclusion_entries(content).unwrap();
        assert_eq!(entries.len(), 3);
        for entry in &entries {
            assert!(matches!(entry, ExclusionEntry::Cidr { .. }));
        }
    }

    #[test]
    fn test_backward_compat_bare_ipv4_matches_like_cidr32() {
        // A bare IP "192.168.1.1" should match exactly the same as "192.168.1.1/32".
        let bare_entries = classify_exclusion_entries("192.168.1.1\n").unwrap();
        let cidr_entries = classify_exclusion_entries("192.168.1.1/32\n").unwrap();
        match (&bare_entries[0], &cidr_entries[0]) {
            (
                ExclusionEntry::Cidr { network: n1, .. },
                ExclusionEntry::Cidr { network: n2, .. },
            ) => {
                assert_eq!(n1, n2);
            }
            _ => panic!("expected both to be Cidr"),
        }
    }

    #[test]
    fn test_backward_compat_bare_ipv6_matches_like_cidr128() {
        let bare_entries = classify_exclusion_entries("::1\n").unwrap();
        let cidr_entries = classify_exclusion_entries("::1/128\n").unwrap();
        match (&bare_entries[0], &cidr_entries[0]) {
            (
                ExclusionEntry::Cidr { network: n1, .. },
                ExclusionEntry::Cidr { network: n2, .. },
            ) => {
                assert_eq!(n1, n2);
            }
            _ => panic!("expected both to be Cidr"),
        }
    }

    #[test]
    fn test_empty_config_no_matches() {
        let config = ExclusionConfig::empty();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(config.find_cidr_match(ip).is_none());
        assert!(config.is_empty());
        assert!(config.wildcards.is_empty());
    }

    // ---------------------------------------------------------------
    // Task 4.2 — debug_assert! tests for matches_wildcard
    // Validates: Requirements 3.2, 3.3
    // ---------------------------------------------------------------

    /// Verifies that `matches_wildcard` panics in debug builds when
    /// the `wildcard_base` is not pre-lowercased.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "wildcard_base must be pre-lowercased")]
    fn test_matches_wildcard_uppercase_base_panics() {
        matches_wildcard("sub.example.com", "EXAMPLE.COM");
    }

    /// Documents the behavioral consequence of violating the lowercase
    /// precondition: in release builds (where `debug_assert!` is stripped),
    /// an un-lowercased base silently fails to match.
    #[cfg(not(debug_assertions))]
    #[test]
    fn test_matches_wildcard_uppercase_base_returns_false() {
        assert!(!matches_wildcard("SUB.EXAMPLE.COM", "EXAMPLE.COM"));
    }

    // ---------------------------------------------------------------
    // Task 9.2 — Unit tests for restored invalid entries
    // Validates: Requirements 7.3
    // ---------------------------------------------------------------

    #[test]
    fn test_triple_colon_rejected() {
        let result = classify_exclusion_entries(&format!("{}\n", ":::1"));
        assert!(result.is_err(), "expected Err for ':::1', got Ok({result:?})");
    }

    #[test]
    fn test_gggg_colon_rejected() {
        let result = classify_exclusion_entries(&format!("{}\n", "gggg::1"));
        assert!(result.is_err(), "expected Err for 'gggg::1', got Ok({result:?})");
    }

    // ---------------------------------------------------------------
    // Task 2.2 — Property 3: CIDR overlap detection correctness
    // Feature: ip-cidr-input, Property 3: CIDR overlap detection correctness
    // Validates: Requirements 4.2, 4.3
    // ---------------------------------------------------------------

    /// Returns true iff one network fully contains the other (the oracle
    /// for overlap between two valid, power-of-2-aligned CIDRs).
    fn networks_overlap(a: IpNet, b: IpNet) -> bool {
        a.contains(&b.network()) || b.contains(&a.network())
    }

    /// Generates a pair of same-family `IpNet` values where the first
    /// is a strict superset of the second (shorter prefix containing
    /// the second's network address).
    fn arb_superset_pair() -> impl Strategy<Value = (IpNet, IpNet)> {
        prop_oneof![
            // IPv4: pick a subnet, then widen the prefix to get a superset.
            (arb_ipv4_net(), 1u8..=32).prop_filter_map(
                "need room to widen prefix",
                |(inner, extra)| {
                    let inner_prefix = inner.prefix_len();
                    let outer_prefix = inner_prefix.checked_sub(extra)?;
                    let mask = if outer_prefix == 0 { 0u32 } else { !0u32 << (32 - outer_prefix) };
                    let outer_addr = Ipv4Addr::from(u32::from(inner.network()) & mask);
                    let outer = ipnet::Ipv4Net::new(outer_addr, outer_prefix).ok()?;
                    // Ensure strict superset (different prefix).
                    if outer.prefix_len() == inner.prefix_len() { return None; }
                    Some((IpNet::V4(outer), IpNet::V4(inner)))
                },
            ),
            // IPv6: same approach.
            (arb_ipv6_net(), 1u8..=128).prop_filter_map(
                "need room to widen prefix",
                |(inner, extra)| {
                    let inner_prefix = inner.prefix_len();
                    let outer_prefix = inner_prefix.checked_sub(extra)?;
                    let mask = if outer_prefix == 0 { 0u128 } else { !0u128 << (128 - outer_prefix) };
                    let outer_addr = Ipv6Addr::from(u128::from(inner.network()) & mask);
                    let outer = ipnet::Ipv6Net::new(outer_addr, outer_prefix).ok()?;
                    if outer.prefix_len() == inner.prefix_len() { return None; }
                    Some((IpNet::V6(outer), IpNet::V6(inner)))
                },
            ),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        /// Subset case: exclusion is a superset of the input network.
        /// `find_cidr_overlap` must return `Some`.
        #[test]
        fn prop_cidr_overlap_subset(
            (superset, subset) in arb_superset_pair(),
        ) {
            let config = ExclusionConfig {
                cidr_entries: vec![CidrEntry {
                    network: superset,
                    original_text: format!("{superset}"),
                    comment: String::new(),
                }],
                wildcards: Vec::new(),
            };
            prop_assert!(
                config.find_cidr_overlap(subset).is_some(),
                "exclusion {superset} contains input {subset}, expected Some",
            );
        }

        /// Superset case: input network is a superset of the exclusion.
        /// `find_cidr_overlap` must return `Some`.
        #[test]
        fn prop_cidr_overlap_superset(
            (superset, subset) in arb_superset_pair(),
        ) {
            let config = ExclusionConfig {
                cidr_entries: vec![CidrEntry {
                    network: subset,
                    original_text: format!("{subset}"),
                    comment: String::new(),
                }],
                wildcards: Vec::new(),
            };
            prop_assert!(
                config.find_cidr_overlap(superset).is_some(),
                "input {superset} contains exclusion {subset}, expected Some",
            );
        }

        /// General case: for any two random networks, `find_cidr_overlap`
        /// agrees with the oracle (`networks_overlap`).
        #[test]
        fn prop_cidr_overlap_general(
            exclusion_net in arb_ip_net(),
            input_net in arb_ip_net(),
        ) {
            let config = ExclusionConfig {
                cidr_entries: vec![CidrEntry {
                    network: exclusion_net,
                    original_text: format!("{exclusion_net}"),
                    comment: String::new(),
                }],
                wildcards: Vec::new(),
            };
            let expected = networks_overlap(exclusion_net, input_net);
            let actual = config.find_cidr_overlap(input_net).is_some();
            prop_assert_eq!(
                actual, expected,
                "exclusion={}, input={}: expected overlap={}, got {}",
                exclusion_net, input_net, expected, actual,
            );
        }
    }

    // ---------------------------------------------------------------
    // Task 2.3 — Unit tests for find_cidr_overlap
    // Validates: Requirements 4.2, 4.3, 4.4
    // ---------------------------------------------------------------

    /// Exclusion is a superset of the input: exclusion `10.0.0.0/8`
    /// fully contains input `10.1.0.0/16`, so overlap must be detected.
    #[test]
    fn test_find_cidr_overlap_exclusion_is_superset() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "10.0.0.0/8".parse().unwrap(),
                original_text: "10.0.0.0/8".into(),
                comment: "broad".into(),
            }],
            wildcards: Vec::new(),
        };
        let input: IpNet = "10.1.0.0/16".parse().unwrap();
        let matched = config.find_cidr_overlap(input);
        assert!(matched.is_some(), "exclusion 10.0.0.0/8 contains input 10.1.0.0/16");
        assert_eq!(matched.unwrap().original_text, "10.0.0.0/8");
    }

    /// Exclusion is a subset of the input: exclusion `192.168.2.0/24`
    /// is fully contained by input `192.168.0.0/16`, so overlap must
    /// be detected (conservative policy excludes the entire input CIDR).
    #[test]
    fn test_find_cidr_overlap_exclusion_is_subset() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "192.168.2.0/24".parse().unwrap(),
                original_text: "192.168.2.0/24".into(),
                comment: "narrow".into(),
            }],
            wildcards: Vec::new(),
        };
        let input: IpNet = "192.168.0.0/16".parse().unwrap();
        let matched = config.find_cidr_overlap(input);
        assert!(matched.is_some(), "input 192.168.0.0/16 contains exclusion 192.168.2.0/24");
        assert_eq!(matched.unwrap().original_text, "192.168.2.0/24");
    }

    /// Disjoint networks: exclusion `10.0.0.0/8` and input `172.16.0.0/12`
    /// share no addresses, so `find_cidr_overlap` must return `None`.
    #[test]
    fn test_find_cidr_overlap_disjoint() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "10.0.0.0/8".parse().unwrap(),
                original_text: "10.0.0.0/8".into(),
                comment: String::new(),
            }],
            wildcards: Vec::new(),
        };
        let input: IpNet = "172.16.0.0/12".parse().unwrap();
        assert!(
            config.find_cidr_overlap(input).is_none(),
            "10.0.0.0/8 and 172.16.0.0/12 are disjoint",
        );
    }

    /// Exact match: exclusion and input are the same network, so overlap
    /// must be detected.
    #[test]
    fn test_find_cidr_overlap_exact_match() {
        let config = ExclusionConfig {
            cidr_entries: vec![CidrEntry {
                network: "192.168.1.0/24".parse().unwrap(),
                original_text: "192.168.1.0/24".into(),
                comment: "exact".into(),
            }],
            wildcards: Vec::new(),
        };
        let input: IpNet = "192.168.1.0/24".parse().unwrap();
        let matched = config.find_cidr_overlap(input);
        assert!(matched.is_some(), "identical networks must overlap");
        assert_eq!(matched.unwrap().original_text, "192.168.1.0/24");
    }
}
