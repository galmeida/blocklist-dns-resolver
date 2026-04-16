//! Stdin reading and line parsing module

use std::collections::HashSet;
use std::io::Read;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::metrics::Metrics;

/// A classified input line from stdin.
///
/// Use this to distinguish domain names from bare IP addresses and CIDR ranges
/// after parsing stdin input with [`parse_lines`].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum InputEntry {
    /// A domain name to be resolved via DNS.
    Domain(String),
    /// A bare IP address (IPv4 or IPv6) to be passed through without resolution.
    Ip(IpAddr),
    /// A CIDR range (IPv4 or IPv6 with prefix length) to be passed through without resolution.
    Cidr(IpNet),
}

/// Parses the `input` text into a set of classified input entries, one per line.
///
/// Use this to extract, classify, and deduplicate entries from raw stdin content
/// after reading. Domain strings are ASCII-lowercased before insertion so that
/// case-varied duplicates (e.g. `Example.COM` and `example.com`) collapse to a
/// single entry. The returned `HashSet` has non-deterministic iteration order.
///
/// Duplicate entries removed during parsing are recorded on the `metrics`
/// counter and logged at `debug` level when the count is greater than zero.
///
/// For each line in the `input`:
/// 1. Strip everything from the first `#` to end of line (inline comment)
/// 2. Trim leading/trailing whitespace
/// 3. Skip empty results
/// 4. Classify: bare IP → CIDR → domain (lowercased)
pub fn parse_lines(input: &str, metrics: &Metrics) -> HashSet<InputEntry> {
    let mut lines_parsed: usize = 0;
    let set: HashSet<InputEntry> = input
        .lines()
        .filter_map(|line| {
            // Strip inline comment: everything from first '#' onward
            let before_comment = match line.find('#') {
                Some(pos) => &line[..pos],
                None => line,
            };
            let trimmed = before_comment.trim();
            if trimmed.is_empty() {
                None
            } else {
                lines_parsed += 1;
                if let Ok(addr) = trimmed.parse::<IpAddr>() {
                    Some(InputEntry::Ip(addr))
                } else if let Ok(net) = trimmed.parse::<IpNet>() {
                    Some(InputEntry::Cidr(net))
                } else {
                    Some(InputEntry::Domain(trimmed.to_ascii_lowercase()))
                }
            }
        })
        .collect();

    let duplicates = lines_parsed - set.len();
    metrics.add_duplicate_entries_removed(duplicates as u64);
    if duplicates > 0 {
        tracing::debug!("removed {duplicates} duplicate entries");
    }

    set
}

/// Reads all of stdin into a string for later parsing by [`parse_lines`].
pub fn read_stdin() -> std::io::Result<String> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    use proptest::prelude::*;

    use super::*;
    use crate::metrics::Metrics;

    /// Extracts domain strings from a set of `InputEntry` values.
    fn domain_strings(entries: &HashSet<InputEntry>) -> Vec<&str> {
        entries
            .iter()
            .filter_map(|e| match e {
                InputEntry::Domain(s) => Some(s.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Validates: Requirements 2.1, 2.2
    /// Justification: Confirms that clean domain lines (no comments, no extra
    /// whitespace) are parsed and returned as-is after trimming.
    #[test]
    fn test_parse_simple_domains() {
        let input = "example.com\ngoogle.com\nlocalhost\n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 3);
        let domains = domain_strings(&result);
        assert!(domains.contains(&"example.com"));
        assert!(domains.contains(&"google.com"));
        assert!(domains.contains(&"localhost"));
    }

    /// Validates: Requirement 3.1
    /// Justification: Confirms that full comment lines (first non-whitespace
    /// character is `#`) are excluded from the output entirely.
    #[test]
    fn test_parse_comment_lines_skipped() {
        let input = "# this is a comment\n  # indented comment\n#another\n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert!(result.is_empty());
    }

    /// Validates: Requirement 3.2
    /// Justification: Confirms that inline comments (text after `#`) are
    /// stripped and only the trimmed domain portion is returned.
    #[test]
    fn test_parse_inline_comments_stripped() {
        let input = "example.com # comment\ngoogle.com#no space\n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 2);
        let domains = domain_strings(&result);
        assert!(domains.contains(&"example.com"));
        assert!(domains.contains(&"google.com"));
    }

    /// Validates: Requirement 4.1
    /// Justification: Confirms that blank lines and whitespace-only lines are
    /// silently skipped without producing any output entries.
    #[test]
    fn test_parse_empty_lines_skipped() {
        let input = "\n   \n\t\n  \t  \n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert!(result.is_empty());
    }

    /// Validates: Requirement 3.3
    /// Justification: Confirms that a line consisting only of a comment (e.g.
    /// `# just a comment`) yields nothing after the inline comment is stripped
    /// and the remainder is trimmed to empty.
    #[test]
    fn test_parse_inline_comment_empty_result() {
        let input = "# just a comment\n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert!(result.is_empty());
    }

    /// Validates: Requirements 2.1, 3.1, 3.2, 4.1
    /// Justification: Exercises a realistic mixed input containing domains,
    /// full comment lines, inline comments, and blank lines to verify all
    /// parsing rules work together correctly.
    #[test]
    fn test_parse_mixed_input() {
        let input = "\
# blocklist domains
example.com
  google.com  # search engine

# more entries
  bad-site.org   
   # trailing comment
";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 3);
        let domains = domain_strings(&result);
        assert!(domains.contains(&"example.com"));
        assert!(domains.contains(&"google.com"));
        assert!(domains.contains(&"bad-site.org"));
    }

    /// Validates: Requirements 1.1, 1.4
    /// Justification: Confirms that a bare IPv4 address is classified as
    /// `InputEntry::Ip`, not as a domain.
    #[test]
    fn test_parse_bare_ipv4() {
        let input = "192.168.1.1\n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 1);
        assert!(result.contains(&InputEntry::Ip("192.168.1.1".parse().unwrap())));
    }

    /// Validates: Requirements 1.1, 1.4
    /// Justification: Confirms that a bare IPv6 address is classified as
    /// `InputEntry::Ip`, not as a domain.
    #[test]
    fn test_parse_bare_ipv6() {
        let input = "::1\n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 1);
        assert!(result.contains(&InputEntry::Ip("::1".parse().unwrap())));
    }

    /// Validates: Requirements 1.2, 1.4
    /// Justification: Confirms that a CIDR range is classified as
    /// `InputEntry::Cidr`, not as a domain or IP.
    #[test]
    fn test_parse_cidr_v4() {
        let input = "10.0.0.0/8\n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 1);
        assert!(result.contains(&InputEntry::Cidr("10.0.0.0/8".parse().unwrap())));
    }

    /// Validates: Requirements 1.2, 1.4
    /// Justification: Confirms that an IPv6 CIDR range is classified as
    /// `InputEntry::Cidr`.
    #[test]
    fn test_parse_cidr_v6() {
        let input = "fd00::/8\n";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 1);
        assert!(result.contains(&InputEntry::Cidr("fd00::/8".parse().unwrap())));
    }

    /// Validates: Requirements 1.1, 1.2, 1.3, 1.5
    /// Justification: Exercises mixed input with domains, IPs, and CIDRs
    /// alongside comments and blank lines to verify classification and
    /// comment-stripping work together.
    #[test]
    fn test_parse_mixed_with_ips_and_cidrs() {
        let input = "\
# header comment
example.com
192.168.1.1 # a server
10.0.0.0/8
  ::1  
fd00::/64
bad-site.org
";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 6);
        assert!(result.contains(&InputEntry::Domain("example.com".to_owned())));
        assert!(result.contains(&InputEntry::Domain("bad-site.org".to_owned())));
        assert!(result.contains(&InputEntry::Ip("192.168.1.1".parse().unwrap())));
        assert!(result.contains(&InputEntry::Ip("::1".parse().unwrap())));
        assert!(result.contains(&InputEntry::Cidr("10.0.0.0/8".parse().unwrap())));
        assert!(result.contains(&InputEntry::Cidr("fd00::/64".parse().unwrap())));
    }

    // --- Dedup-specific unit tests (Task 6.1) ---

    /// Validates that domain deduplication is case-insensitive: mixed-case
    /// variants of the same domain collapse to a single lowercased entry.
    ///
    /// **Validates: Requirement 2.2**
    #[test]
    fn test_dedup_domain_case_insensitive() {
        let input = "Example.COM\nexample.com";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 1);
        assert!(result.contains(&InputEntry::Domain("example.com".to_owned())));
    }

    /// Validates that two identical domain lines produce a single entry.
    ///
    /// **Validates: Requirement 4.3**
    #[test]
    fn test_dedup_removes_exact_domain_duplicate() {
        let input = "example.com\nexample.com";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 1);
    }

    /// Validates that two identical IP lines produce a single entry.
    ///
    /// **Validates: Requirement 3.1**
    #[test]
    fn test_dedup_removes_exact_ip_duplicate() {
        let input = "192.168.1.1\n192.168.1.1";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 1);
        assert!(result.contains(&InputEntry::Ip("192.168.1.1".parse().unwrap())));
    }

    /// Validates that two identical CIDR lines produce a single entry.
    ///
    /// **Validates: Requirement 3.2**
    #[test]
    fn test_dedup_removes_exact_cidr_duplicate() {
        let input = "10.0.0.0/8\n10.0.0.0/8";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 1);
        assert!(result.contains(&InputEntry::Cidr("10.0.0.0/8".parse().unwrap())));
    }

    /// Validates that overlapping CIDR ranges are NOT merged: different prefix
    /// lengths on the same network address remain as distinct entries.
    ///
    /// **Validates: Requirement 3.3**
    #[test]
    fn test_dedup_overlapping_cidrs_not_merged() {
        let input = "10.0.0.0/8\n10.0.0.0/16";
        let m = Metrics::new();
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 2);
    }

    /// Validates that empty, whitespace-only, and comment-only input produces
    /// an empty set.
    ///
    /// **Validates: Requirement 4.6**
    #[test]
    fn test_dedup_empty_input() {
        let m = Metrics::new();

        let result = parse_lines("", &m);
        assert!(result.is_empty());

        let result = parse_lines("   \n\t\n  \t  ", &m);
        assert!(result.is_empty());

        let result = parse_lines("# comment\n# another comment", &m);
        assert!(result.is_empty());
    }

    /// Validates that a single non-blank, non-comment line produces a set with
    /// exactly one element, for each entry type (domain, IP, CIDR).
    ///
    /// **Validates: Requirement 4.7**
    #[test]
    fn test_dedup_single_entry() {
        let m = Metrics::new();

        let result = parse_lines("example.com", &m);
        assert_eq!(result.len(), 1);

        let result = parse_lines("192.168.1.1", &m);
        assert_eq!(result.len(), 1);

        let result = parse_lines("10.0.0.0/8", &m);
        assert_eq!(result.len(), 1);
    }

    /// Validates that the `duplicate_entries_removed` metric accurately reflects
    /// the number of duplicate lines dropped during parsing.
    ///
    /// **Validates: Requirement 6.2**
    #[test]
    fn test_dedup_metrics_count() {
        let m = Metrics::new();
        // 5 candidate lines, 2 unique entries → 3 duplicates
        let input = "example.com\nExample.COM\nexample.com\n192.168.1.1\n192.168.1.1";
        let result = parse_lines(input, &m);
        assert_eq!(result.len(), 2);
        assert_eq!(m.duplicate_entries_removed(), 3);
    }

    // --- Property-based test helpers ---

    /// Generates optional leading whitespace (spaces/tabs, 0–6 chars).
    fn arb_leading_ws() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(String::new()),
            proptest::string::string_regex("[ \t]{1,6}").unwrap(),
        ]
    }

    /// Generates an optional inline `# comment` suffix.
    fn arb_inline_comment() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(String::new()),
            proptest::string::string_regex(" {0,3}# ?[a-z ]{0,20}").unwrap(),
        ]
    }

    /// Wraps `core` text with optional leading whitespace and inline comment.
    fn arb_decorated_line(core: impl Strategy<Value = String>) -> impl Strategy<Value = String> {
        (arb_leading_ws(), core, arb_inline_comment())
            .prop_map(|(ws, c, comment)| format!("{ws}{c}{comment}"))
    }

    /// Generates a valid CIDR string that is NOT also a bare IP (prefix < max).
    fn arb_cidr_str() -> impl Strategy<Value = (IpNet, String)> {
        prop_oneof![
            (any::<std::net::Ipv4Addr>(), 0u8..=31).prop_map(|(addr, prefix)| {
                let net: IpNet = format!("{addr}/{prefix}").parse().unwrap();
                (net, net.to_string())
            }),
            (any::<std::net::Ipv6Addr>(), 0u8..=127).prop_map(|(addr, prefix)| {
                let net: IpNet = format!("{addr}/{prefix}").parse().unwrap();
                (net, net.to_string())
            }),
        ]
    }

    /// Generates a domain-like string that cannot parse as an IP or CIDR.
    fn arb_domain_str() -> impl Strategy<Value = String> {
        proptest::string::string_regex("[a-z][a-z0-9-]{0,10}\\.[a-z]{2,5}")
            .unwrap()
            .prop_filter("must not parse as IP or CIDR", |s| {
                s.parse::<IpAddr>().is_err() && s.parse::<IpNet>().is_err()
            })
    }

    /// Generates a domain-like string with mixed ASCII case that cannot parse
    /// as an IP or CIDR. Used to verify ASCII lowercasing in `parse_lines`.
    fn arb_mixed_case_domain_str() -> impl Strategy<Value = String> {
        proptest::string::string_regex("[a-zA-Z][a-zA-Z0-9-]{0,10}\\.[a-zA-Z]{2,5}")
            .unwrap()
            .prop_filter("must not parse as IP or CIDR", |s| {
                s.parse::<IpAddr>().is_err() && s.parse::<IpNet>().is_err()
            })
    }

    /// Computes the `DefaultHasher` hash of the value.
    fn compute_hash(entry: &InputEntry) -> u64 {
        let mut hasher = DefaultHasher::new();
        entry.hash(&mut hasher);
        hasher.finish()
    }

    /// Generates a random `InputEntry` across all three variants.
    fn arb_input_entry() -> impl Strategy<Value = InputEntry> {
        prop_oneof![
            arb_domain_str().prop_map(InputEntry::Domain),
            any::<IpAddr>().prop_map(InputEntry::Ip),
            arb_cidr_str().prop_map(|(net, _)| InputEntry::Cidr(net)),
        ]
    }

    // Feature: dedup-input, Property 1: InputEntry Hash/Eq contract
    // Validates: Requirements 1.2, 1.3, 1.4, 1.5
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        /// Verifies that cloning an `InputEntry` preserves equality and hash,
        /// and that entries of different variants are never equal.
        ///
        /// **Validates: Requirements 1.2, 1.3, 1.4, 1.5**
        #[test]
        fn prop_input_entry_hash_eq_contract(
            entry in arb_input_entry(),
            domain in arb_domain_str(),
            ip in any::<IpAddr>(),
        ) {
            // Same-variant same-value: clone must be equal with identical hash.
            let cloned = entry.clone();
            prop_assert_eq!(&entry, &cloned);
            prop_assert_eq!(compute_hash(&entry), compute_hash(&cloned));

            // Different variants: Domain vs Ip must compare as not equal.
            let d = InputEntry::Domain(domain);
            let i = InputEntry::Ip(ip);
            prop_assert_ne!(&d, &i);
        }
    }

    // Feature: dedup-input, Property 2: Domain ASCII lowercasing
    // Validates: Requirements 2.1, 2.3
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        /// Verifies that `parse_lines` ASCII-lowercases domain strings: all
        /// ASCII uppercase bytes become lowercase and all non-uppercase ASCII
        /// bytes are preserved unchanged.
        ///
        /// **Validates: Requirements 2.1, 2.3**
        #[test]
        fn prop_domain_ascii_lowercasing(
            domain in arb_mixed_case_domain_str(),
        ) {
            let m = Metrics::new();
            let result = parse_lines(&domain, &m);
            prop_assert_eq!(result.len(), 1, "expected exactly one entry for domain line");

            let entry = result.iter().next().unwrap();
            match entry {
                InputEntry::Domain(stored) => {
                    // Length must be preserved (ASCII case change is byte-for-byte).
                    prop_assert_eq!(stored.len(), domain.len());

                    for (orig, lowered) in domain.bytes().zip(stored.bytes()) {
                        if orig.is_ascii_uppercase() {
                            // ASCII uppercase must become lowercase equivalent.
                            prop_assert_eq!(lowered, orig.to_ascii_lowercase());
                        } else {
                            // All other bytes must be unchanged.
                            prop_assert_eq!(lowered, orig);
                        }
                    }
                }
                _ => prop_assert!(false, "domain string classified as IP or Cidr"),
            }
        }
    }

    // Feature: ip-cidr-input, Property 1: Input classification correctness
    // Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5, 2.4
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        #[test]
        fn prop_input_classification_correctness(
            ip in arb_decorated_line(any::<IpAddr>().prop_map(|a| a.to_string())),
            (expected_net, cidr_core) in arb_cidr_str(),
            cidr in arb_decorated_line(arb_cidr_str().prop_map(|(_, s)| s)),
            domain_core in arb_domain_str(),
            domain in arb_decorated_line(arb_domain_str()),
        ) {
            let m = Metrics::new();

            // --- Bare IP classification ---
            let ip_results = parse_lines(&ip, &m);
            prop_assert_eq!(ip_results.len(), 1, "expected exactly one entry for IP line");
            let ip_entry = ip_results.iter().next().unwrap();
            match ip_entry {
                InputEntry::Ip(_) => {} // correct
                InputEntry::Cidr(_) => prop_assert!(false, "bare IP classified as Cidr"),
                InputEntry::Domain(_) => prop_assert!(false, "bare IP classified as Domain"),
            }

            // --- CIDR classification ---
            let cidr_results = parse_lines(&cidr, &m);
            prop_assert_eq!(cidr_results.len(), 1, "expected exactly one entry for CIDR line");
            let cidr_entry = cidr_results.iter().next().unwrap();
            match cidr_entry {
                InputEntry::Cidr(_) => {} // correct
                InputEntry::Domain(_) => prop_assert!(false, "CIDR classified as Domain"),
                InputEntry::Ip(_) => {
                    // A CIDR with prefix == host bits (e.g. /32 or /128) may
                    // have its network address parse as a bare IP first — this
                    // is acceptable per the parse-order rule (IP before CIDR).
                }
            }

            // --- Domain classification ---
            let domain_results = parse_lines(&domain, &m);
            prop_assert_eq!(domain_results.len(), 1, "expected exactly one entry for domain line");
            let domain_entry = domain_results.iter().next().unwrap();
            match domain_entry {
                InputEntry::Domain(s) => {
                    // The parsed domain must equal the lowercased, trimmed,
                    // comment-stripped core.
                    let before_hash = match domain.find('#') {
                        Some(pos) => &domain[..pos],
                        None => &domain,
                    };
                    prop_assert_eq!(s, &before_hash.trim().to_ascii_lowercase());
                }
                _ => prop_assert!(false, "domain string classified as IP or Cidr"),
            }

            // --- Decorated CIDR with known IpNet: verify parsed value ---
            let decorated_cidr = format!("  {cidr_core}  ");
            let cidr_val_results = parse_lines(&decorated_cidr, &m);
            prop_assert_eq!(cidr_val_results.len(), 1);
            let cidr_val_entry = cidr_val_results.iter().next().unwrap();
            match cidr_val_entry {
                InputEntry::Cidr(net) => prop_assert_eq!(net, &expected_net),
                InputEntry::Ip(addr) => {
                    // /32 or /128 — network addr matches as bare IP first
                    prop_assert_eq!(addr, &expected_net.network());
                }
                InputEntry::Domain(_) => prop_assert!(false, "known CIDR classified as Domain"),
            }

            // --- Domain value round-trip ---
            let domain_val_results = parse_lines(&domain_core, &m);
            prop_assert_eq!(domain_val_results.len(), 1);
            let domain_val_entry = domain_val_results.iter().next().unwrap();
            match domain_val_entry {
                InputEntry::Domain(s) => prop_assert_eq!(s, &domain_core),
                _ => prop_assert!(false, "domain core classified as IP or Cidr"),
            }
        }
    }

    /// Represents a generated line type for building mixed multi-line inputs.
    #[derive(Clone, Debug)]
    enum LineKind {
        /// A domain with mixed case; the canonical form is the lowercased string.
        Domain(String),
        /// A bare IP address.
        Ip(IpAddr),
        /// A CIDR range (prefix < host-bits max, so it won't parse as bare IP).
        Cidr(IpNet),
        /// A full comment line (e.g. `# some text`).
        Comment(String),
        /// A blank or whitespace-only line.
        Blank(String),
    }

    /// Generates a random `LineKind` across all five categories.
    fn arb_line_kind() -> impl Strategy<Value = LineKind> {
        prop_oneof![
            3 => arb_mixed_case_domain_str().prop_map(LineKind::Domain),
            2 => any::<IpAddr>().prop_map(LineKind::Ip),
            2 => arb_cidr_str().prop_map(|(net, _)| LineKind::Cidr(net)),
            1 => proptest::string::string_regex("# ?[a-z ]{0,20}")
                .unwrap()
                .prop_map(LineKind::Comment),
            1 => proptest::string::string_regex("[ \t]{0,4}")
                .unwrap()
                .prop_map(LineKind::Blank),
        ]
    }

    /// Renders a `LineKind` into the text that would appear on a single input line.
    fn render_line(kind: &LineKind) -> String {
        match kind {
            LineKind::Domain(s) => s.clone(),
            LineKind::Ip(addr) => addr.to_string(),
            LineKind::Cidr(net) => net.to_string(),
            LineKind::Comment(c) => c.clone(),
            LineKind::Blank(b) => b.clone(),
        }
    }

    // Feature: dedup-input, Property 3: Deduplication correctness
    // Validates: Requirements 3.1, 3.2, 10.1, 10.2, 10.3
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        /// Verifies that `parse_lines` deduplicates correctly: the returned
        /// set size equals an independently computed unique count (domains
        /// lowercased, IPs by value, CIDRs by value). When duplicates exist,
        /// the set size is strictly less than the number of candidate lines.
        ///
        /// **Validates: Requirements 3.1, 3.2, 10.1, 10.2, 10.3**
        #[test]
        fn prop_dedup_correctness(
            base_lines in proptest::collection::vec(arb_line_kind(), 1..30),
            dup_indices in proptest::collection::vec(0usize..30, 1..10),
        ) {
            // Build the line list: base lines plus intentional duplicates
            // selected by index (mod base length).
            let mut all_lines = base_lines.clone();
            for &idx in &dup_indices {
                let src = idx % base_lines.len();
                all_lines.push(base_lines[src].clone());
            }

            // Render into a multi-line string.
            let input: String = all_lines
                .iter()
                .map(render_line)
                .collect::<Vec<_>>()
                .join("\n");

            // --- Independently compute expected unique set ---
            let mut domain_set = HashSet::new();
            let mut ip_set: HashSet<IpAddr> = HashSet::new();
            let mut cidr_set: HashSet<IpNet> = HashSet::new();
            let mut candidate_lines: usize = 0;

            for kind in &all_lines {
                match kind {
                    LineKind::Domain(s) => {
                        candidate_lines += 1;
                        domain_set.insert(s.to_ascii_lowercase());
                    }
                    LineKind::Ip(addr) => {
                        candidate_lines += 1;
                        ip_set.insert(*addr);
                    }
                    LineKind::Cidr(net) => {
                        candidate_lines += 1;
                        cidr_set.insert(*net);
                    }
                    LineKind::Comment(_) | LineKind::Blank(_) => {}
                }
            }

            let total_unique = domain_set.len() + ip_set.len() + cidr_set.len();

            // --- Run parse_lines ---
            let m = Metrics::new();
            let result = parse_lines(&input, &m);

            // Set size must equal independently computed unique count.
            prop_assert_eq!(
                result.len(),
                total_unique,
                "set size {actual} != expected unique {expected}",
                actual = result.len(),
                expected = total_unique,
            );

            // When duplicates exist, set size must be strictly less than
            // candidate lines parsed.
            if candidate_lines > total_unique {
                prop_assert!(
                    result.len() < candidate_lines,
                    "expected set size {set} < candidate lines {cand} when duplicates present",
                    set = result.len(),
                    cand = candidate_lines,
                );
            }
        }
    }

    // Feature: dedup-input, Property 4: Duplicate count metrics accuracy
    // Validates: Requirements 4.3, 6.2
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        /// Verifies that `metrics.duplicate_entries_removed()` equals the
        /// number of non-blank, non-comment candidate lines minus the size
        /// of the returned `HashSet`.
        ///
        /// **Validates: Requirements 4.3, 6.2**
        #[test]
        fn prop_duplicate_count_metrics(
            base_lines in proptest::collection::vec(arb_line_kind(), 1..30),
            dup_indices in proptest::collection::vec(0usize..30, 1..10),
        ) {
            // Build the line list: base lines plus intentional duplicates
            // selected by index (mod base length).
            let mut all_lines = base_lines.clone();
            for &idx in &dup_indices {
                let src = idx % base_lines.len();
                all_lines.push(base_lines[src].clone());
            }

            // Render into a multi-line string.
            let input: String = all_lines
                .iter()
                .map(render_line)
                .collect::<Vec<_>>()
                .join("\n");

            // Independently count candidate lines (non-blank, non-comment).
            let candidate_lines: usize = all_lines
                .iter()
                .filter(|kind| !matches!(kind, LineKind::Comment(_) | LineKind::Blank(_)))
                .count();

            // Fresh Metrics instance so the counter starts at 0.
            let m = Metrics::new();
            let result = parse_lines(&input, &m);

            let expected_duplicates = candidate_lines - result.len();
            prop_assert_eq!(
                m.duplicate_entries_removed(),
                expected_duplicates as u64,
                "metrics duplicate count {actual} != expected {expected}",
                actual = m.duplicate_entries_removed(),
                expected = expected_duplicates,
            );
        }
    }
}
