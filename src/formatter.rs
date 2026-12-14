//! Output formatting module

use std::net::IpAddr;

use crate::exclusion::{matches_wildcard, CidrEntry, ExclusionConfig};
use crate::resolver::ResolveResult;

/// Maximum display width of an IPv6 address string (e.g. `ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff`).
const MAX_IPV6_LEN: usize = 39;

/// Renders a single IP line into the output buffer.
///
/// Use this for both IPv4 and IPv6 addresses to keep the exclusion rendering
/// logic in one place.
fn render_ip_line(
    output: &mut String,
    addr: IpAddr,
    domain: &str,
    wildcard_match: Option<(&str, &str)>,
    exclusions: &ExclusionConfig,
) {
    if let Some((pattern, comment)) = wildcard_match {
        if comment.is_empty() {
            output.push_str(&format!("# {addr} - excluded: {pattern} ({domain})\n"));
        } else {
            output.push_str(&format!(
                "# {addr} - excluded: {pattern} ({domain}) [{comment}]\n"
            ));
        }
    } else if let Some(cidr_entry) = exclusions.find_cidr_match(addr) {
        let original = &cidr_entry.original_text;
        if cidr_entry.comment.is_empty() {
            output.push_str(&format!("# {addr} - excluded: {original} ({domain})\n"));
        } else {
            let comment = &cidr_entry.comment;
            output.push_str(&format!(
                "# {addr} - excluded: {original} ({domain}) [{comment}]\n"
            ));
        }
    } else {
        output.push_str(&format!(
            "{addr:<width$} # {domain}\n",
            width = MAX_IPV6_LEN
        ));
    }
}

/// Formats the given [`ResolveResult`] into the output string for stdout.
///
/// Use this when you need to render resolved IP addresses for the user.
/// Each IP address is printed as `<ip_address> # <domain_name>`, one per line,
/// unless the IP is excluded — in which case it is rendered as
/// `# <ip> - excluded: <entry> (<domain>) [<comment>]` (comment bracket
/// section omitted when the comment is empty).
///
/// Exclusion logic:
/// 1. If `domain` matches any wildcard in `exclusions.wildcards`, all IPs use
///    the wildcard pattern as the exclusion entry.
/// 2. Otherwise, each IP is checked against `exclusions.cidr_entries` via
///    `exclusions.find_cidr_match` individually.
///
/// IPv4 addresses appear first, followed by IPv6 addresses.
/// CNAME chain data is ignored. Returns an empty string when the `result` contains no addresses.
/// An empty exclusion config means all lines are normal (no exclusions).
pub fn format_output(result: &ResolveResult, domain: &str, exclusions: &ExclusionConfig) -> String {
    // Check for wildcard match — takes precedence over CIDR entries.
    let wildcard_match: Option<(&str, &str)> = exclusions
        .wildcards
        .iter()
        .find(|(_, base, _)| matches_wildcard(domain, base))
        .map(|(pattern, _, comment)| (pattern.as_str(), comment.as_str()));

    let mut output = String::new();

    for ip in &result.ipv4_addresses {
        let addr = IpAddr::V4(*ip);
        render_ip_line(&mut output, addr, domain, wildcard_match, exclusions);
    }

    for ip in &result.ipv6_addresses {
        let addr = IpAddr::V6(*ip);
        render_ip_line(&mut output, addr, domain, wildcard_match, exclusions);
    }

    // Trim trailing newline for consistency
    if output.ends_with('\n') {
        output.pop();
    }

    output
}

/// Use this when rendering a single IP with one or more associated domains
/// after the dedup phase has collapsed duplicate IPs.
///
/// Looks up the IP against the exclusion config via `find_cidr_match`. When
/// excluded, renders a commented exclusion line with all domains in the
/// parenthetical field. When not excluded, renders a padded IP line with
/// domains comma-separated in the comment field.
pub fn format_ip_line(addr: IpAddr, domains: &[String], exclusions: &ExclusionConfig) -> String {
    let domain_list = domains.join(", ");
    if let Some(cidr_entry) = exclusions.find_cidr_match(addr) {
        let entry = &cidr_entry.original_text;
        if cidr_entry.comment.is_empty() {
            format!("# {addr} - excluded: {entry} ({domain_list})")
        } else {
            let comment = &cidr_entry.comment;
            format!("# {addr} - excluded: {entry} ({domain_list}) [{comment}]")
        }
    } else {
        format!("{addr:<width$} # {domain_list}", width = MAX_IPV6_LEN)
    }
}

/// Formats a passthrough entry (bare IP or CIDR) for stdout output.
///
/// Use this when rendering an input line that bypasses DNS resolution.
/// When `exclusion` is `None`, the entry is formatted as a normal output line
/// with column-width padding. When `exclusion` is `Some`, the entry is
/// formatted as a commented exclusion line matching the format used by
/// resolved IP exclusions.
pub fn format_passthrough_entry(entry_text: &str, exclusion: Option<&CidrEntry>) -> String {
    match exclusion {
        Some(cidr) => {
            let original = &cidr.original_text;
            if cidr.comment.is_empty() {
                format!("# {entry_text} - excluded: {original} ({entry_text})")
            } else {
                let comment = &cidr.comment;
                format!("# {entry_text} - excluded: {original} ({entry_text}) [{comment}]")
            }
        }
        None => {
            format!("{entry_text:<width$} # {entry_text}", width = MAX_IPV6_LEN)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exclusion::{CidrEntry, ExclusionConfig};
    use ipnet::IpNet;
    use proptest::prelude::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// Verifies that a single IPv4 address is formatted correctly
    /// in dotted-decimal notation with the domain comment. Without this test,
    /// basic output formatting correctness would be unverified.
    #[test]
    fn test_single_ipv4() {
        let result = ResolveResult {
            ipv4_addresses: vec!["198.51.100.1".parse().unwrap()],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let output = format_output(&result, "example.com", &ExclusionConfig::empty());
        assert_eq!(
            output,
            "198.51.100.1                            # example.com"
        );
    }

    /// Verifies that a single IPv6 address is formatted correctly
    /// in colon-hex notation with the domain comment.
    #[test]
    fn test_single_ipv6() {
        let result = ResolveResult {
            ipv4_addresses: vec![],
            ipv6_addresses: vec!["2001:db8::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let output = format_output(&result, "example.com", &ExclusionConfig::empty());
        assert_eq!(
            output,
            "2001:db8::1                             # example.com"
        );
    }

    /// Verifies that multiple IP addresses (both v4 and v6) each
    /// appear on their own line with the correct format.
    #[test]
    fn test_mixed_ipv4_and_ipv6() {
        let result = ResolveResult {
            ipv4_addresses: vec![
                "198.51.100.1".parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
            ],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let output = format_output(&result, "example.com", &ExclusionConfig::empty());
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "198.51.100.1                            # example.com"
        );
        assert_eq!(
            lines[1],
            "192.0.2.1                               # example.com"
        );
        assert_eq!(
            lines[2],
            "::1                                     # example.com"
        );
    }

    /// Verifies that CNAME chain data present in ResolveResult
    /// is completely ignored in the formatted output. Without this test, CNAME
    /// data could leak into user-visible output.
    #[test]
    fn test_cname_chain_ignored() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: vec![],
            cname_chain: vec![
                "alias.example.com".to_string(),
                "target.example.com".to_string(),
            ],
            warnings: vec![],
        };
        let output = format_output(&result, "example.com", &ExclusionConfig::empty());
        assert_eq!(
            output,
            "192.0.2.1                               # example.com"
        );
        assert!(!output.contains("alias"));
        assert!(!output.contains("target"));
    }

    /// Verifies that an empty ResolveResult produces an empty
    /// string, ensuring no spurious output when no addresses are found.
    #[test]
    fn test_empty_result() {
        let result = ResolveResult {
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let output = format_output(&result, "example.com", &ExclusionConfig::empty());
        assert_eq!(output, "");
    }

    // Ensures that for any combination of non-empty CNAME chains and IP addresses,
    // format_output never leaks CNAME domain strings into the output. Only IP address lines in
    // `<ip> # <domain>` format should appear. This property test catches regressions where CNAME
    // chain data could accidentally be included in user-visible output across the full input space.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_cname_excluded_from_output(
            ipv4 in proptest::collection::vec(any::<Ipv4Addr>(), 0..10),
            ipv6 in proptest::collection::vec(any::<Ipv6Addr>(), 0..10),
            cname_chain in proptest::collection::vec("[a-z]{3,12}\\.[a-z]{2,5}", 1..=10),
            domain in "[a-z]{1,10}\\.[a-z]{2,5}",
        ) {
            let total = ipv4.len() + ipv6.len();
            prop_assume!(total > 0);

            let result = ResolveResult {
                ipv4_addresses: ipv4,
                ipv6_addresses: ipv6,
                cname_chain: cname_chain.clone(),
                warnings: vec![],
            };
            let output = format_output(&result, &domain, &ExclusionConfig::empty());

            // No CNAME domain string should appear anywhere in the output
            for cname in &cname_chain {
                prop_assert!(
                    !output.contains(cname),
                    "Output should not contain CNAME '{}', but got:\n{}", cname, output
                );
            }

            // Every line must be a valid IP line in `<ip padded to 39> # <domain>` format
            let separator = format!(" # {}", domain);
            for line in output.lines() {
                prop_assert!(
                    line.ends_with(&separator),
                    "Line '{}' does not end with '{}'", line, separator
                );
                let ip_part = line.strip_suffix(&separator).unwrap().trim();
                let is_valid_ip = ip_part.parse::<Ipv4Addr>().is_ok()
                    || ip_part.parse::<Ipv6Addr>().is_ok();
                prop_assert!(is_valid_ip, "IP part '{}' is not a valid IP address", ip_part);
            }
        }
    }

    /// Single excluded IPv4 → excluded line format.
    #[test]
    fn test_single_excluded_ipv4() {
        let result = ResolveResult {
            ipv4_addresses: vec!["10.0.0.1".parse().unwrap()],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let mut exclusions = ExclusionConfig::empty();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(addr, 32).unwrap(),
            original_text: addr.to_string(),
            comment: String::new(),
        });
        let output = format_output(&result, "example.com", &exclusions);
        assert_eq!(output, "# 10.0.0.1 - excluded: 10.0.0.1 (example.com)");
    }

    /// Single excluded IPv6 → excluded line format.
    #[test]
    fn test_single_excluded_ipv6() {
        let result = ResolveResult {
            ipv4_addresses: vec![],
            ipv6_addresses: vec!["2001:db8::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let addr: IpAddr = "2001:db8::1".parse().unwrap();
        let mut exclusions = ExclusionConfig::empty();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(addr, 128).unwrap(),
            original_text: addr.to_string(),
            comment: String::new(),
        });
        let output = format_output(&result, "example.com", &exclusions);
        assert_eq!(
            output,
            "# 2001:db8::1 - excluded: 2001:db8::1 (example.com)"
        );
    }

    /// Mixed excluded and non-excluded IPs → mixed output, IPv4 before IPv6.
    #[test]
    fn test_mixed_excluded_and_normal() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip1: IpAddr = "192.0.2.2".parse().unwrap();
        let ip2: IpAddr = "::1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip1, 32).unwrap(),
            original_text: ip1.to_string(),
            comment: String::new(),
        });
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip2, 128).unwrap(),
            original_text: ip2.to_string(),
            comment: String::new(),
        });
        let output = format_output(&result, "test.org", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(
            lines[0],
            "192.0.2.1                               # test.org"
        );
        assert_eq!(lines[1], "# 192.0.2.2 - excluded: 192.0.2.2 (test.org)");
        assert_eq!(lines[2], "# ::1 - excluded: ::1 (test.org)");
        assert_eq!(
            lines[3],
            "2001:db8::1                             # test.org"
        );
    }

    /// All IPs in exclusion set → all excluded lines.
    #[test]
    fn test_all_excluded() {
        let result = ResolveResult {
            ipv4_addresses: vec!["10.0.0.1".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "::1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip1, 32).unwrap(),
            original_text: ip1.to_string(),
            comment: String::new(),
        });
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip2, 128).unwrap(),
            original_text: ip2.to_string(),
            comment: String::new(),
        });
        let output = format_output(&result, "example.com", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "# 10.0.0.1 - excluded: 10.0.0.1 (example.com)");
        assert_eq!(lines[1], "# ::1 - excluded: ::1 (example.com)");
    }

    /// Exclusion set has IPs but none match resolved IPs → all normal lines.
    #[test]
    fn test_none_excluded_with_nonempty_set() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip1: IpAddr = "203.0.113.99".parse().unwrap();
        let ip2: IpAddr = "fe80::1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip1, 32).unwrap(),
            original_text: ip1.to_string(),
            comment: String::new(),
        });
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip2, 128).unwrap(),
            original_text: ip2.to_string(),
            comment: String::new(),
        });
        let output = format_output(&result, "example.com", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "192.0.2.1                               # example.com"
        );
        assert_eq!(
            lines[1],
            "::1                                     # example.com"
        );
    }

    /// Empty ResolveResult with non-empty exclusion set → empty string.
    #[test]
    fn test_empty_result_with_exclusions() {
        let result = ResolveResult {
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "::1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip1, 32).unwrap(),
            original_text: ip1.to_string(),
            comment: String::new(),
        });
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip2, 128).unwrap(),
            original_text: ip2.to_string(),
            comment: String::new(),
        });
        let output = format_output(&result, "example.com", &exclusions);
        assert_eq!(output, "");
    }

    // Ensures that for any combination of IPv4/IPv6 addresses and any valid
    // domain, format_output produces exactly one line per IP in the `<ip> # <domain>` format.
    // This property test catches formatting regressions across the full input space that
    // example-based tests alone would miss, such as edge-case IP representations or unusual
    // domain strings.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_output_format_correctness(
            ipv4 in proptest::collection::vec(any::<Ipv4Addr>(), 0..10),
            ipv6 in proptest::collection::vec(any::<Ipv6Addr>(), 0..10),
            domain in "[a-z]{1,10}\\.[a-z]{2,5}",
        ) {
            let total = ipv4.len() + ipv6.len();
            prop_assume!(total > 0);

            let result = ResolveResult {
                ipv4_addresses: ipv4.clone(),
                ipv6_addresses: ipv6.clone(),
                cname_chain: vec![],
                warnings: vec![],
            };
            let output = format_output(&result, &domain, &ExclusionConfig::empty());
            let lines: Vec<&str> = output.lines().collect();

            // Line count must equal total number of IP addresses
            prop_assert_eq!(lines.len(), total, "Expected {} lines, got {}", total, lines.len());

            for line in &lines {
                // Each line must contain " # " followed by the domain
                let separator = format!(" # {}", domain);
                prop_assert!(
                    line.ends_with(&separator),
                    "Line '{}' does not end with '{}'", line, separator
                );

                // The IP part (before " # ") must be a valid IP address (trimmed of padding)
                let ip_part = line.strip_suffix(&separator).unwrap().trim();
                let is_valid_ip = ip_part.parse::<Ipv4Addr>().is_ok()
                    || ip_part.parse::<Ipv6Addr>().is_ok();
                prop_assert!(is_valid_ip, "IP part '{}' is not a valid IP address", ip_part);
            }
        }
    }

    /// Wildcard match with some IPs also in ip_map — all lines use wildcard
    /// pattern as reason (wildcard takes precedence over ip_map).
    #[test]
    fn test_wildcard_precedence_over_ip_map() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        // Only one IP is in cidr_entries, but wildcard should override all.
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip, 32).unwrap(),
            original_text: "some-domain.com".into(),
            comment: String::new(),
        });
        exclusions
            .wildcards
            .push(("*.example.com".into(), "example.com".into(), String::new()));

        let output = format_output(&result, "sub.example.com", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "# 192.0.2.1 - excluded: *.example.com (sub.example.com)"
        );
        assert_eq!(
            lines[1],
            "# 192.0.2.2 - excluded: *.example.com (sub.example.com)"
        );
        assert_eq!(
            lines[2],
            "# ::1 - excluded: *.example.com (sub.example.com)"
        );
    }

    /// Wildcard match with no IPs in ip_map — all lines use wildcard pattern
    /// as reason.
    #[test]
    fn test_wildcard_no_ip_map_entries() {
        let result = ResolveResult {
            ipv4_addresses: vec!["10.0.0.1".parse().unwrap()],
            ipv6_addresses: vec!["2001:db8::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        exclusions
            .wildcards
            .push(("*.test.org".into(), "test.org".into(), String::new()));

        let output = format_output(&result, "test.org", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "# 10.0.0.1 - excluded: *.test.org (test.org)");
        assert_eq!(lines[1], "# 2001:db8::1 - excluded: *.test.org (test.org)");
    }

    /// Wildcard match with all IPs also in ip_map — every line is an exclusion
    /// line with wildcard reason (not ip_map reason).
    #[test]
    fn test_wildcard_all_ips_in_ip_map() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "::1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip1, 32).unwrap(),
            original_text: "other-reason.com".into(),
            comment: String::new(),
        });
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip2, 128).unwrap(),
            original_text: "another.com".into(),
            comment: String::new(),
        });
        exclusions
            .wildcards
            .push(("*.example.com".into(), "example.com".into(), String::new()));

        let output = format_output(&result, "example.com", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "# 192.0.2.1 - excluded: *.example.com (example.com)"
        );
        assert_eq!(lines[1], "# ::1 - excluded: *.example.com (example.com)");
    }

    /// Domain-reason exclusion: IP in ip_map with domain name as reason.
    #[test]
    fn test_domain_reason_exclusion() {
        let result = ResolveResult {
            ipv4_addresses: vec!["198.51.100.1".parse().unwrap()],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip, 32).unwrap(),
            original_text: "blocked.example.com".into(),
            comment: String::new(),
        });

        let output = format_output(&result, "other.com", &exclusions);
        assert_eq!(
            output,
            "# 198.51.100.1 - excluded: blocked.example.com (other.com)"
        );
    }

    /// IP-reason exclusion: IP in ip_map with IP string as reason (backward compat).
    #[test]
    fn test_ip_reason_exclusion_backward_compat() {
        let result = ResolveResult {
            ipv4_addresses: vec!["10.0.0.1".parse().unwrap()],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip, 32).unwrap(),
            original_text: "10.0.0.1".into(),
            comment: String::new(),
        });

        let output = format_output(&result, "example.com", &exclusions);
        assert_eq!(output, "# 10.0.0.1 - excluded: 10.0.0.1 (example.com)");
    }

    /// Wildcard exclusion: domain matches wildcard, all IPs excluded with
    /// wildcard pattern as reason.
    #[test]
    fn test_wildcard_exclusion_format() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        exclusions
            .wildcards
            .push(("*.blocked.com".into(), "blocked.com".into(), String::new()));

        let output = format_output(&result, "sub.blocked.com", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "# 192.0.2.1 - excluded: *.blocked.com (sub.blocked.com)"
        );
        assert_eq!(
            lines[1],
            "# ::1 - excluded: *.blocked.com (sub.blocked.com)"
        );
    }

    /// Mixed scenario: some IPs excluded by ip_map, some not, no wildcard match.
    #[test]
    fn test_mixed_ip_map_no_wildcard() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip1: IpAddr = "192.0.2.2".parse().unwrap();
        let ip2: IpAddr = "2001:db8::1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip1, 32).unwrap(),
            original_text: "bad-domain.com".into(),
            comment: String::new(),
        });
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip2, 128).unwrap(),
            original_text: ip2.to_string(),
            comment: String::new(),
        });

        let output = format_output(&result, "query.org", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(
            lines[0],
            "192.0.2.1                               # query.org"
        );
        assert_eq!(
            lines[1],
            "# 192.0.2.2 - excluded: bad-domain.com (query.org)"
        );
        assert_eq!(
            lines[2],
            "::1                                     # query.org"
        );
        assert_eq!(
            lines[3],
            "# 2001:db8::1 - excluded: 2001:db8::1 (query.org)"
        );
    }

    /// Empty config: no exclusions — all normal lines.
    #[test]
    fn test_empty_config_all_normal() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let output = format_output(&result, "example.com", &ExclusionConfig::empty());
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "192.0.2.1                               # example.com"
        );
        assert_eq!(
            lines[1],
            "::1                                     # example.com"
        );
    }

    /// Backward compatibility: ip_map has IPs with IP strings as reasons
    /// (simulates old IP-only exclusion file behavior).
    #[test]
    fn test_backward_compat_ip_only_exclusions() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.168.1.1".parse().unwrap(), "10.0.0.1".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip1: IpAddr = "192.168.1.1".parse().unwrap();
        let ip2: IpAddr = "::1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip1, 32).unwrap(),
            original_text: ip1.to_string(),
            comment: String::new(),
        });
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip2, 128).unwrap(),
            original_text: ip2.to_string(),
            comment: String::new(),
        });

        let output = format_output(&result, "example.com", &exclusions);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "# 192.168.1.1 - excluded: 192.168.1.1 (example.com)"
        );
        assert_eq!(
            lines[1],
            "10.0.0.1                                # example.com"
        );
        assert_eq!(lines[2], "# ::1 - excluded: ::1 (example.com)");
    }

    /// Exclusion with comment: output includes `[<comment>]` bracket section.
    #[test]
    fn test_exclusion_with_comment() {
        let result = ResolveResult {
            ipv4_addresses: vec!["10.0.0.1".parse().unwrap()],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip, 32).unwrap(),
            original_text: "10.0.0.1".into(),
            comment: "CDN provider".into(),
        });

        let output = format_output(&result, "example.com", &exclusions);
        assert_eq!(
            output,
            "# 10.0.0.1 - excluded: 10.0.0.1 (example.com) [CDN provider]"
        );
    }

    /// Exclusion without comment: output has no bracket section.
    #[test]
    fn test_exclusion_without_comment() {
        let result = ResolveResult {
            ipv4_addresses: vec!["10.0.0.1".parse().unwrap()],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(ip, 32).unwrap(),
            original_text: "10.0.0.1".into(),
            comment: String::new(),
        });

        let output = format_output(&result, "example.com", &exclusions);
        assert_eq!(output, "# 10.0.0.1 - excluded: 10.0.0.1 (example.com)");
    }

    /// Wildcard exclusion with comment and input domain in output.
    #[test]
    fn test_wildcard_exclusion_with_comment() {
        let result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: vec![],
            cname_chain: vec![],
            warnings: vec![],
        };
        let mut exclusions = ExclusionConfig::empty();
        exclusions.wildcards.push((
            "*.blocked.com".into(),
            "blocked.com".into(),
            "ad network".into(),
        ));

        let output = format_output(&result, "sub.blocked.com", &exclusions);
        assert_eq!(
            output,
            "# 192.0.2.1 - excluded: *.blocked.com (sub.blocked.com) [ad network]"
        );
    }

    /// Generates a valid DNS label (1–10 lowercase alphanumeric chars).
    fn arb_label() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9]{0,8}[a-z0-9]"
    }

    /// Generates a valid domain name with 2–4 labels.
    fn arb_domain() -> impl Strategy<Value = String> {
        proptest::collection::vec(arb_label(), 2..=4).prop_map(|labels| labels.join("."))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_exclusion_output_format(
            ipv4 in proptest::collection::vec(any::<Ipv4Addr>(), 1..=5),
            ipv6 in proptest::collection::vec(any::<Ipv6Addr>(), 0..=3),
            domain in arb_domain(),
            has_comment in any::<bool>(),
            comment_text in "[a-zA-Z0-9]{1,20}",
            original_text in "[a-zA-Z0-9.:/]{1,30}",
        ) {
            let comment = if has_comment { comment_text.clone() } else { String::new() };
            let mut exclusions = ExclusionConfig::empty();

            // Add a CIDR entry for each IPv4 address (host-prefix /32).
            for &ip in &ipv4 {
                let addr = IpAddr::V4(ip);
                exclusions.cidr_entries.push(CidrEntry {
                    network: IpNet::new(addr, 32).unwrap(),
                    original_text: original_text.clone(),
                    comment: comment.clone(),
                });
            }

            // Add a CIDR entry for each IPv6 address (host-prefix /128).
            for &ip in &ipv6 {
                let addr = IpAddr::V6(ip);
                exclusions.cidr_entries.push(CidrEntry {
                    network: IpNet::new(addr, 128).unwrap(),
                    original_text: original_text.clone(),
                    comment: comment.clone(),
                });
            }

            let result = ResolveResult {
                ipv4_addresses: ipv4.clone(),
                ipv6_addresses: ipv6.clone(),
                cname_chain: vec![],
                warnings: vec![],
            };
            let output = format_output(&result, &domain, &exclusions);
            let total = ipv4.len() + ipv6.len();
            let lines: Vec<&str> = output.lines().collect();

            prop_assert_eq!(
                lines.len(), total,
                "Expected {} lines, got {}", total, lines.len()
            );

            for line in &lines {
                // Every line must be an exclusion comment line.
                prop_assert!(
                    line.starts_with("# "),
                    "Line should start with '# ': {line}"
                );

                // Must contain the exclusion marker with original_text and domain.
                let marker = format!("- excluded: {original_text} ({domain})");
                prop_assert!(
                    line.contains(&marker),
                    "Line missing exclusion marker '{marker}': {line}"
                );

                if has_comment {
                    let bracket = format!("[{comment_text}]");
                    prop_assert!(
                        line.ends_with(&bracket),
                        "Line should end with '{bracket}': {line}"
                    );
                } else {
                    prop_assert!(
                        !line.contains('['),
                        "Line should not contain '[' when comment is empty: {line}"
                    );
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_wildcard_precedence_over_cidr(
            base_domain in arb_domain(),
            sub_label in arb_label(),
            ipv4 in proptest::collection::vec(any::<Ipv4Addr>(), 1..=3),
        ) {
            let domain = format!("{sub_label}.{base_domain}");
            let pattern = format!("*.{base_domain}");

            let mut exclusions = ExclusionConfig::empty();

            // Add CIDR entries for each IP — these should be overridden by wildcard.
            let cidr_original = "cidr-should-not-appear".to_string();
            for &ip in &ipv4 {
                let addr = IpAddr::V4(ip);
                exclusions.cidr_entries.push(CidrEntry {
                    network: IpNet::new(addr, 32).unwrap(),
                    original_text: cidr_original.clone(),
                    comment: String::new(),
                });
            }

            // Add wildcard pattern — should take precedence.
            exclusions.wildcards.push((
                pattern.clone(),
                base_domain.clone(),
                String::new(),
            ));

            let result = ResolveResult {
                ipv4_addresses: ipv4.clone(),
                ipv6_addresses: vec![],
                cname_chain: vec![],
                warnings: vec![],
            };
            let output = format_output(&result, &domain, &exclusions);
            let lines: Vec<&str> = output.lines().collect();

            prop_assert_eq!(
                lines.len(), ipv4.len(),
                "Expected {} lines, got {}", ipv4.len(), lines.len()
            );

            for line in &lines {
                // Every line must use the wildcard pattern, not the CIDR original_text.
                prop_assert!(
                    line.contains(&format!("- excluded: {pattern}")),
                    "Line should use wildcard pattern '{pattern}' as reason: {line}"
                );
                prop_assert!(
                    !line.contains(&cidr_original),
                    "Line should NOT contain CIDR original_text '{cidr_original}': {line}"
                );
                // Must include the domain in parentheses.
                prop_assert!(
                    line.contains(&format!("({domain})")),
                    "Line should contain '({domain})': {line}"
                );
            }
        }
    }

    /// Bare IPv4 passthrough produces padded output with the IP as both
    /// the left-hand value and the source annotation.
    #[test]
    fn test_passthrough_bare_ipv4() {
        let output = format_passthrough_entry("192.0.2.1", None);
        assert_eq!(
            output,
            "192.0.2.1                               # 192.0.2.1"
        );
    }

    /// Bare IPv6 passthrough produces padded output with the IP as both
    /// the left-hand value and the source annotation.
    #[test]
    fn test_passthrough_bare_ipv6() {
        let output = format_passthrough_entry("2001:db8::1", None);
        assert_eq!(
            output,
            "2001:db8::1                             # 2001:db8::1"
        );
    }

    /// CIDR passthrough produces padded output with the CIDR text as both
    /// the left-hand value and the source annotation.
    #[test]
    fn test_passthrough_cidr() {
        let output = format_passthrough_entry("10.0.0.0/8", None);
        assert_eq!(
            output,
            "10.0.0.0/8                              # 10.0.0.0/8"
        );
    }

    /// Long IPv6 CIDR that exceeds the 39-char column width is never
    /// truncated — Rust's `{:<39}` naturally widens for longer strings.
    #[test]
    fn test_passthrough_long_ipv6_cidr_no_truncation() {
        let long_entry = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128";
        let output = format_passthrough_entry(long_entry, None);
        // Entry is 43 chars, exceeding the 39-char column width.
        // The full entry must appear on both sides of the separator.
        assert!(output.starts_with(long_entry));
        assert!(output.ends_with(&format!("# {long_entry}")));
        assert!(output.contains(long_entry));
    }

    /// Excluded passthrough entry with an empty comment omits the bracket
    /// section entirely.
    #[test]
    fn test_passthrough_excluded_empty_comment() {
        let cidr = CidrEntry {
            network: "10.0.0.0/8".parse::<IpNet>().unwrap(),
            original_text: "10.0.0.0/8".into(),
            comment: String::new(),
        };
        let output = format_passthrough_entry("10.1.0.0/16", Some(&cidr));
        assert_eq!(output, "# 10.1.0.0/16 - excluded: 10.0.0.0/8 (10.1.0.0/16)");
    }

    /// Excluded passthrough entry with a non-empty comment appends the
    /// `[comment]` bracket section.
    #[test]
    fn test_passthrough_excluded_with_comment() {
        let cidr = CidrEntry {
            network: "10.0.0.0/8".parse::<IpNet>().unwrap(),
            original_text: "10.0.0.0/8".into(),
            comment: "internal range".into(),
        };
        let output = format_passthrough_entry("10.1.0.0/16", Some(&cidr));
        assert_eq!(
            output,
            "# 10.1.0.0/16 - excluded: 10.0.0.0/8 (10.1.0.0/16) [internal range]"
        );
    }

    // ---------------------------------------------------------------
    // format_ip_line tests
    // ---------------------------------------------------------------

    /// Single non-excluded domain produces the standard padded IP line,
    /// identical to the existing single-domain format.
    #[test]
    fn test_format_ip_line_single_non_excluded() {
        let addr: IpAddr = "198.51.100.1".parse().unwrap();
        let domains = vec!["example.com".to_string()];
        let output = format_ip_line(addr, &domains, &ExclusionConfig::empty());
        assert_eq!(
            output,
            "198.51.100.1                            # example.com"
        );
    }

    /// Multiple non-excluded domains are comma-separated in the comment.
    #[test]
    fn test_format_ip_line_multi_non_excluded() {
        let addr: IpAddr = "192.0.2.1".parse().unwrap();
        let domains = vec![
            "alpha.com".to_string(),
            "beta.org".to_string(),
            "gamma.net".to_string(),
        ];
        let output = format_ip_line(addr, &domains, &ExclusionConfig::empty());
        assert_eq!(
            output,
            "192.0.2.1                               # alpha.com, beta.org, gamma.net"
        );
    }

    /// Single excluded domain with a comment includes the bracket section.
    #[test]
    fn test_format_ip_line_single_excluded_with_comment() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let domains = vec!["example.com".to_string()];
        let mut exclusions = ExclusionConfig::empty();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(addr, 32).unwrap(),
            original_text: "10.0.0.0/8".into(),
            comment: "private range".into(),
        });
        let output = format_ip_line(addr, &domains, &exclusions);
        assert_eq!(
            output,
            "# 10.0.0.1 - excluded: 10.0.0.0/8 (example.com) [private range]"
        );
    }

    /// Single excluded domain without a comment omits the bracket section.
    #[test]
    fn test_format_ip_line_single_excluded_no_comment() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let domains = vec!["example.com".to_string()];
        let mut exclusions = ExclusionConfig::empty();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(addr, 32).unwrap(),
            original_text: "10.0.0.1".into(),
            comment: String::new(),
        });
        let output = format_ip_line(addr, &domains, &exclusions);
        assert_eq!(output, "# 10.0.0.1 - excluded: 10.0.0.1 (example.com)");
    }

    /// Multiple excluded domains with a comment are comma-separated in
    /// the parenthetical, followed by the bracket section.
    #[test]
    fn test_format_ip_line_multi_excluded_with_comment() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let domains = vec!["alpha.com".to_string(), "beta.org".to_string()];
        let mut exclusions = ExclusionConfig::empty();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(addr, 32).unwrap(),
            original_text: "10.0.0.0/8".into(),
            comment: "CDN".into(),
        });
        let output = format_ip_line(addr, &domains, &exclusions);
        assert_eq!(
            output,
            "# 10.0.0.1 - excluded: 10.0.0.0/8 (alpha.com, beta.org) [CDN]"
        );
    }

    /// Multiple excluded domains without a comment omit the bracket section.
    #[test]
    fn test_format_ip_line_multi_excluded_no_comment() {
        let addr: IpAddr = "2001:db8::1".parse().unwrap();
        let domains = vec![
            "a.com".to_string(),
            "b.com".to_string(),
            "c.com".to_string(),
        ];
        let mut exclusions = ExclusionConfig::empty();
        exclusions.cidr_entries.push(CidrEntry {
            network: IpNet::new(addr, 128).unwrap(),
            original_text: "2001:db8::/32".into(),
            comment: String::new(),
        });
        let output = format_ip_line(addr, &domains, &exclusions);
        assert_eq!(
            output,
            "# 2001:db8::1 - excluded: 2001:db8::/32 (a.com, b.com, c.com)"
        );
    }
}
