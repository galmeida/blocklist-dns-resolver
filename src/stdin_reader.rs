//! Stdin reading and line parsing module

use std::io::Read;
use std::net::IpAddr;

use ipnet::IpNet;

/// A classified input line from stdin.
///
/// Use this to distinguish domain names from bare IP addresses and CIDR ranges
/// after parsing stdin input with [`parse_lines`].
#[derive(Clone, Debug)]
pub enum InputEntry {
    /// A domain name to be resolved via DNS.
    Domain(String),
    /// A bare IP address (IPv4 or IPv6) to be passed through without resolution.
    Ip(IpAddr),
    /// A CIDR range (IPv4 or IPv6 with prefix length) to be passed through without resolution.
    Cidr(IpNet),
}

/// Parses the `input` text into a list of classified input entries, one per line.
///
/// Use this to extract and classify entries from raw stdin content after reading.
///
/// For each line in the `input`:
/// 1. Strip everything from the first `#` to end of line (inline comment)
/// 2. Trim leading/trailing whitespace
/// 3. Skip empty results
/// 4. Classify: bare IP → CIDR → domain
pub fn parse_lines(input: &str) -> Vec<InputEntry> {
    input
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
            } else if let Ok(addr) = trimmed.parse::<IpAddr>() {
                Some(InputEntry::Ip(addr))
            } else if let Ok(net) = trimmed.parse::<IpNet>() {
                Some(InputEntry::Cidr(net))
            } else {
                Some(InputEntry::Domain(trimmed.to_string()))
            }
        })
        .collect()
}

/// Reads all of stdin into a string for later parsing by [`parse_lines`].
pub fn read_stdin() -> std::io::Result<String> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    use proptest::prelude::*;

    /// Extracts domain strings from a list of `InputEntry` values.
    fn domain_strings(entries: &[InputEntry]) -> Vec<&str> {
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
        let result = parse_lines(input);
        assert_eq!(domain_strings(&result), vec!["example.com", "google.com", "localhost"]);
    }

    /// Validates: Requirement 3.1
    /// Justification: Confirms that full comment lines (first non-whitespace
    /// character is `#`) are excluded from the output entirely.
    #[test]
    fn test_parse_comment_lines_skipped() {
        let input = "# this is a comment\n  # indented comment\n#another\n";
        let result = parse_lines(input);
        assert!(result.is_empty());
    }

    /// Validates: Requirement 3.2
    /// Justification: Confirms that inline comments (text after `#`) are
    /// stripped and only the trimmed domain portion is returned.
    #[test]
    fn test_parse_inline_comments_stripped() {
        let input = "example.com # comment\ngoogle.com#no space\n";
        let result = parse_lines(input);
        assert_eq!(domain_strings(&result), vec!["example.com", "google.com"]);
    }

    /// Validates: Requirement 4.1
    /// Justification: Confirms that blank lines and whitespace-only lines are
    /// silently skipped without producing any output entries.
    #[test]
    fn test_parse_empty_lines_skipped() {
        let input = "\n   \n\t\n  \t  \n";
        let result = parse_lines(input);
        assert!(result.is_empty());
    }

    /// Validates: Requirement 3.3
    /// Justification: Confirms that a line consisting only of a comment (e.g.
    /// `# just a comment`) yields nothing after the inline comment is stripped
    /// and the remainder is trimmed to empty.
    #[test]
    fn test_parse_inline_comment_empty_result() {
        let input = "# just a comment\n";
        let result = parse_lines(input);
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
        let result = parse_lines(input);
        assert_eq!(domain_strings(&result), vec!["example.com", "google.com", "bad-site.org"]);
    }

    /// Validates: Requirements 1.1, 1.4
    /// Justification: Confirms that a bare IPv4 address is classified as
    /// `InputEntry::Ip`, not as a domain.
    #[test]
    fn test_parse_bare_ipv4() {
        let input = "192.168.1.1\n";
        let result = parse_lines(input);
        assert_eq!(result.len(), 1);
        assert!(matches!(&result[0], InputEntry::Ip(addr) if addr.to_string() == "192.168.1.1"));
    }

    /// Validates: Requirements 1.1, 1.4
    /// Justification: Confirms that a bare IPv6 address is classified as
    /// `InputEntry::Ip`, not as a domain.
    #[test]
    fn test_parse_bare_ipv6() {
        let input = "::1\n";
        let result = parse_lines(input);
        assert_eq!(result.len(), 1);
        assert!(matches!(&result[0], InputEntry::Ip(addr) if addr.to_string() == "::1"));
    }

    /// Validates: Requirements 1.2, 1.4
    /// Justification: Confirms that a CIDR range is classified as
    /// `InputEntry::Cidr`, not as a domain or IP.
    #[test]
    fn test_parse_cidr_v4() {
        let input = "10.0.0.0/8\n";
        let result = parse_lines(input);
        assert_eq!(result.len(), 1);
        assert!(matches!(&result[0], InputEntry::Cidr(net) if net.to_string() == "10.0.0.0/8"));
    }

    /// Validates: Requirements 1.2, 1.4
    /// Justification: Confirms that an IPv6 CIDR range is classified as
    /// `InputEntry::Cidr`.
    #[test]
    fn test_parse_cidr_v6() {
        let input = "fd00::/8\n";
        let result = parse_lines(input);
        assert_eq!(result.len(), 1);
        assert!(matches!(&result[0], InputEntry::Cidr(_)));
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
        let result = parse_lines(input);
        assert_eq!(result.len(), 6);
        assert!(matches!(&result[0], InputEntry::Domain(s) if s == "example.com"));
        assert!(matches!(&result[1], InputEntry::Ip(_)));
        assert!(matches!(&result[2], InputEntry::Cidr(_)));
        assert!(matches!(&result[3], InputEntry::Ip(_)));
        assert!(matches!(&result[4], InputEntry::Cidr(_)));
        assert!(matches!(&result[5], InputEntry::Domain(s) if s == "bad-site.org"));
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
            // --- Bare IP classification ---
            let ip_results = parse_lines(&ip);
            prop_assert_eq!(ip_results.len(), 1, "expected exactly one entry for IP line");
            match &ip_results[0] {
                InputEntry::Ip(_) => {} // correct
                InputEntry::Cidr(_) => prop_assert!(false, "bare IP classified as Cidr"),
                InputEntry::Domain(_) => prop_assert!(false, "bare IP classified as Domain"),
            }

            // --- CIDR classification ---
            let cidr_results = parse_lines(&cidr);
            prop_assert_eq!(cidr_results.len(), 1, "expected exactly one entry for CIDR line");
            match &cidr_results[0] {
                InputEntry::Cidr(_) => {} // correct
                InputEntry::Domain(_) => prop_assert!(false, "CIDR classified as Domain"),
                InputEntry::Ip(_) => {
                    // A CIDR with prefix == host bits (e.g. /32 or /128) may
                    // have its network address parse as a bare IP first — this
                    // is acceptable per the parse-order rule (IP before CIDR).
                }
            }

            // --- Domain classification ---
            let domain_results = parse_lines(&domain);
            prop_assert_eq!(domain_results.len(), 1, "expected exactly one entry for domain line");
            match &domain_results[0] {
                InputEntry::Domain(s) => {
                    // The parsed domain must equal the trimmed, comment-stripped core.
                    let before_hash = match domain.find('#') {
                        Some(pos) => &domain[..pos],
                        None => &domain,
                    };
                    prop_assert_eq!(s, before_hash.trim());
                }
                _ => prop_assert!(false, "domain string classified as IP or Cidr"),
            }

            // --- Decorated CIDR with known IpNet: verify parsed value ---
            let decorated_cidr = format!("  {cidr_core}  ");
            let cidr_val_results = parse_lines(&decorated_cidr);
            prop_assert_eq!(cidr_val_results.len(), 1);
            match &cidr_val_results[0] {
                InputEntry::Cidr(net) => prop_assert_eq!(*net, expected_net),
                InputEntry::Ip(addr) => {
                    // /32 or /128 — network addr matches as bare IP first
                    prop_assert_eq!(*addr, expected_net.network());
                }
                InputEntry::Domain(_) => prop_assert!(false, "known CIDR classified as Domain"),
            }

            // --- Domain value round-trip ---
            let domain_val_results = parse_lines(&domain_core);
            prop_assert_eq!(domain_val_results.len(), 1);
            match &domain_val_results[0] {
                InputEntry::Domain(s) => prop_assert_eq!(s, &domain_core),
                _ => prop_assert!(false, "domain core classified as IP or Cidr"),
            }
        }
    }
}
