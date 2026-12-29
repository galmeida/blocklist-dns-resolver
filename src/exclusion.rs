//! Exclusion list parsing and name matching module

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;

use crate::blocklist::Row;
use crate::resolver::{normalize_domain, validate_domain};

/// An exclusion list entry, as shown in the output next to what it excluded.
#[derive(Clone, Debug, PartialEq)]
pub struct ExclusionReason {
    /// The entry as written in the exclusion file.
    pub entry: String,
    /// The inline comment from the exclusion file, or empty string if none.
    pub comment: String,
    /// Whether the entry is a domain name or wildcard, not an address.
    pub is_name: bool,
}

/// The parsed exclusion list.
///
/// Networks, names and wildcards refer to their entry by its position in
/// `reasons`, which follows the file order.
#[derive(Debug, Default)]
pub struct ExclusionConfig {
    pub reasons: Vec<ExclusionReason>,
    /// Excluded networks. Bare IPs are stored as /32 or /128.
    pub networks: Vec<Row>,
    /// Domain names to resolve, whose addresses are excluded.
    pub names: HashMap<String, u32>,
    /// Base domains of the wildcards: `example.com` for `*.example.com`.
    wildcards: HashMap<String, u32>,
}

impl ExclusionConfig {
    /// Builds the config from entries in file order. When a name or wildcard is
    /// repeated, the first one is kept.
    fn from_entries(entries: Vec<ExclusionEntry>) -> Self {
        let mut config = Self::default();
        for entry in entries {
            let id = config.reasons.len() as u32;
            let (entry, comment, is_name) = match entry {
                ExclusionEntry::Cidr {
                    network,
                    original_text,
                    comment,
                } => {
                    config.networks.push(Row {
                        net: network,
                        source: id,
                    });
                    (original_text, comment, false)
                }
                ExclusionEntry::Domain { domain, comment } => {
                    config.names.entry(normalize_domain(&domain)).or_insert(id);
                    (domain, comment, true)
                }
                ExclusionEntry::Wildcard {
                    pattern,
                    base,
                    comment,
                } => {
                    config.wildcards.entry(base).or_insert(id);
                    (pattern, comment, true)
                }
            };
            config.reasons.push(ExclusionReason {
                entry,
                comment,
                is_name,
            });
        }
        config
    }

    /// Returns the closest entry that matches a normalized domain name: the
    /// name itself, or else the longest wildcard.
    ///
    /// A wildcard `*.example.com` matches `example.com` and all its subdomains.
    pub fn match_name(&self, domain: &str) -> Option<u32> {
        let mut parents = std::iter::successors(Some(domain), |name| {
            name.split_once('.').map(|(_, parent)| parent)
        });
        self.names
            .get(domain)
            .or_else(|| parents.find_map(|name| self.wildcards.get(name)))
            .copied()
    }
}

/// Classifies a single exclusion list entry.
#[derive(Debug, PartialEq)]
pub(crate) enum ExclusionEntry {
    /// A CIDR entry (explicit like 10.0.0.0/8, or bare IP normalized to /32 or /128).
    Cidr {
        network: IpNet,
        original_text: String,
        comment: String,
    },
    Domain {
        domain: String,
        comment: String,
    },
    Wildcard {
        pattern: String,
        base: String,
        comment: String,
    },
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
            let prefix_len = match addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            let network = IpNet::new(addr, prefix_len).unwrap();
            entries.push(ExclusionEntry::Cidr {
                network,
                original_text: text.to_string(),
                comment,
            });
            continue;
        }

        // Check for wildcard pattern.
        if let Some(base) = text.strip_prefix("*.") {
            let base = normalize_domain(base.trim());
            validate_domain(&base).map_err(|e| {
                format!(
                    "invalid wildcard pattern on line {} of exclusion list: '{}' — {}",
                    i + 1,
                    text,
                    e,
                )
            })?;
            entries.push(ExclusionEntry::Wildcard {
                pattern: text.to_string(),
                base,
                comment,
            });
            continue;
        }

        // Try CIDR parse (contains a slash).
        if text.contains('/') {
            let net: IpNet = text.parse().map_err(|e| {
                format!(
                    "invalid CIDR entry on line {} of exclusion list: '{}' — {e}",
                    i + 1,
                    text
                )
            })?;
            // Reject host bits set.
            if net.addr() != net.network() {
                let suggested = IpNet::new(net.network(), net.prefix_len()).unwrap();
                return Err(format!(
                    "invalid CIDR entry on line {} of exclusion list: '{}' — host bits must be zero; did you mean {}?",
                    i + 1, text, suggested,
                ));
            }
            entries.push(ExclusionEntry::Cidr {
                network: net,
                original_text: text.to_string(),
                comment,
            });
            continue;
        }

        // Try as domain name.
        validate_domain(&normalize_domain(text)).map_err(|e| {
            format!(
                "invalid entry on line {} of exclusion list: '{}' — {}",
                i + 1,
                text,
                e,
            )
        })?;
        entries.push(ExclusionEntry::Domain {
            domain: text.to_string(),
            comment,
        });
    }

    Ok(entries)
}

/// Reads and parses an exclusion list file, without resolving its names.
///
/// Errors on I/O failure or invalid entries.
pub fn load_exclusion_file(path: &Path) -> Result<ExclusionConfig, String> {
    let content = std::fs::read_to_string(path).map_err(|e| {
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

    let config = ExclusionConfig::from_entries(classify_exclusion_entries(&content)?);
    tracing::info!(
        "loaded exclusion list: {} IPs and networks, {} names, {} wildcard patterns",
        config.networks.len(),
        config.names.len(),
        config.wildcards.len(),
    );
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::collection::hash_set;
    use proptest::prelude::*;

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

    // --- Unit tests for exclusion parsing ---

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
        proptest::collection::vec(arb_label(), 2..=4).prop_map(|labels| labels.join("."))
    }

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
        assert_eq!(
            entries[0],
            ExclusionEntry::Domain {
                domain: "example.com".into(),
                comment: String::new()
            }
        );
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
        assert_eq!(
            entries[1],
            ExclusionEntry::Domain {
                domain: "example.com".into(),
                comment: String::new()
            }
        );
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
        assert!(
            err.contains("line 2"),
            "error should mention line 2, got: {err}"
        );
        assert!(
            err.contains("bad!entry"),
            "error should mention the invalid text, got: {err}"
        );
    }

    #[test]
    fn test_classify_invalid_wildcard_base_error() {
        let content = "*.-invalid.com\n";
        let err = classify_exclusion_entries(content).unwrap_err();
        assert!(
            err.contains("line 1"),
            "error should mention line 1, got: {err}"
        );
        assert!(
            err.contains("wildcard"),
            "error should mention wildcard, got: {err}"
        );
    }

    /// Generates a valid IPv4 CIDR network (host bits zeroed).
    fn arb_ipv4_net() -> impl Strategy<Value = ipnet::Ipv4Net> {
        (any::<u32>(), 0u8..=32).prop_map(|(bits, prefix)| {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            let network_bits = bits & mask;
            let addr = Ipv4Addr::from(network_bits);
            ipnet::Ipv4Net::new(addr, prefix).unwrap()
        })
    }

    /// Generates a valid IPv6 CIDR network (host bits zeroed).
    fn arb_ipv6_net() -> impl Strategy<Value = ipnet::Ipv6Net> {
        (any::<u128>(), 0u8..=128).prop_map(|(bits, prefix)| {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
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

    /// Generates a CIDR string with host bits intentionally set, for testing
    /// that the parser rejects CIDRs whose host portion is non-zero.
    fn arb_cidr_with_host_bits() -> impl Strategy<Value = (String, IpNet)> {
        prop_oneof![
            (any::<u32>(), 1u8..=31).prop_filter_map(
                "host bits must be non-zero",
                |(bits, prefix)| {
                    let mask = !0u32 << (32 - prefix);
                    let host_bits = bits & !mask;
                    if host_bits == 0 {
                        return None;
                    }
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
                    if host_bits == 0 {
                        return None;
                    }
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
        assert!(
            err.contains("line 1"),
            "error should mention line 1, got: {err}"
        );
    }

    #[test]
    fn test_cidr_ipv6_prefix_129_error() {
        let result = classify_exclusion_entries("::1/129\n");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("line 1"),
            "error should mention line 1, got: {err}"
        );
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
            ExclusionEntry::Cidr {
                network,
                original_text,
                comment,
            } => {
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
    fn test_triple_colon_rejected() {
        let result = classify_exclusion_entries(&format!("{}\n", ":::1"));
        assert!(
            result.is_err(),
            "expected Err for ':::1', got Ok({result:?})"
        );
    }

    #[test]
    fn test_gggg_colon_rejected() {
        let result = classify_exclusion_entries(&format!("{}\n", "gggg::1"));
        assert!(
            result.is_err(),
            "expected Err for 'gggg::1', got Ok({result:?})"
        );
    }

    // --- Loading and name matching ---

    fn config(content: &str) -> ExclusionConfig {
        ExclusionConfig::from_entries(classify_exclusion_entries(content).unwrap())
    }

    /// Returns the text of the entry that matches `domain`.
    fn matched<'a>(config: &'a ExclusionConfig, domain: &str) -> Option<&'a str> {
        config
            .match_name(domain)
            .map(|id| config.reasons[id as usize].entry.as_str())
    }

    #[test]
    fn test_load_file_keeps_entries_in_order() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut file,
            b"192.0.2.1 # router\n*.example.com\nexample.org\n198.51.100.0/24\n",
        )
        .unwrap();
        let config = load_exclusion_file(file.path()).unwrap();

        let entries: Vec<_> = config
            .reasons
            .iter()
            .map(|r| (r.entry.as_str(), r.comment.as_str(), r.is_name))
            .collect();
        assert_eq!(
            entries,
            [
                ("192.0.2.1", "router", false),
                ("*.example.com", "", true),
                ("example.org", "", true),
                ("198.51.100.0/24", "", false),
            ]
        );
        let row = |net: &str, source| Row {
            net: net.parse().unwrap(),
            source,
        };
        assert_eq!(
            config.networks,
            [row("192.0.2.1/32", 0), row("198.51.100.0/24", 3)]
        );
        assert_eq!(config.names, HashMap::from([("example.org".into(), 2)]));
    }

    #[test]
    fn test_load_file_errors() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, b"192.0.2.1\nbad!entry\n").unwrap();
        let err = load_exclusion_file(file.path()).unwrap_err();
        assert!(err.contains("line 2") && err.contains("bad!entry"), "{err}");

        let missing = file.path().with_extension("missing");
        let err = load_exclusion_file(&missing).unwrap_err();
        assert!(err.contains("not found"), "{err}");
    }

    #[test]
    fn test_wildcard_matches_base_and_subdomains_only() {
        let config = config("*.Example.com\n");
        for domain in ["example.com", "sub.example.com", "a.b.example.com"] {
            assert_eq!(matched(&config, domain), Some("*.Example.com"), "{domain}");
        }
        for domain in ["notexample.com", "1example.com", "com", "example.org"] {
            assert_eq!(matched(&config, domain), None, "{domain}");
        }
    }

    #[test]
    fn test_domain_does_not_match_subdomains() {
        let config = config("example.com\n");
        assert_eq!(matched(&config, "example.com"), Some("example.com"));
        assert_eq!(matched(&config, "sub.example.com"), None);
    }

    /// The closest entry wins, whatever the file order.
    #[test]
    fn test_closest_name_entry_wins() {
        let config = config("*.example.com\n*.b.example.com\nc.b.example.com\n");
        assert_eq!(matched(&config, "a.example.com"), Some("*.example.com"));
        assert_eq!(matched(&config, "a.b.example.com"), Some("*.b.example.com"));
        assert_eq!(matched(&config, "c.b.example.com"), Some("c.b.example.com"));
    }

    #[test]
    fn test_first_of_repeated_names_wins() {
        let config = config("example.com # one\nEXAMPLE.com. # two\n");
        assert_eq!(config.match_name("example.com"), Some(0));
        assert_eq!(config.names.len(), 1);
    }
}
