//! Input reading and line parsing module

use std::io::{self, BufRead};
use std::net::IpAddr;

use ipnet::IpNet;

use crate::metrics::Metrics;
use crate::resolver::normalize_domain;

/// The entries to block. Both lists are sorted and have no duplicates.
#[derive(Debug, Default, PartialEq)]
pub struct Input {
    /// Domain names to resolve, in the form given by [`normalize_domain`].
    pub names: Vec<String>,
    /// IP addresses (as `/32` or `/128`) and networks, without host bits.
    pub networks: Vec<IpNet>,
}

impl Input {
    /// Use this when a single domain is given instead of a list.
    pub fn from_domain(domain: &str) -> Self {
        Self {
            names: vec![normalize_domain(domain)],
            networks: Vec::new(),
        }
    }
}

/// Reads entries from `reader`, one per line.
///
/// Blank lines and `#` comments are ignored. Each entry is an IP address, else
/// a network, else a domain name. Entries are converted to one form before
/// duplicates are removed: `Example.COM.` equals `example.com`, `192.0.2.1/32`
/// equals `192.0.2.1`, and `192.0.2.9/24` equals `192.0.2.0/24`.
///
/// The number of duplicates is recorded in `metrics`.
pub fn parse_lines(mut reader: impl BufRead, metrics: &Metrics) -> io::Result<Input> {
    let mut input = Input::default();
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let entry = line.split('#').next().unwrap_or_default().trim();
        if entry.is_empty() {
            // Skip blank lines and comments.
        } else if let Ok(addr) = entry.parse::<IpAddr>() {
            input.networks.push(IpNet::from(addr));
        } else if let Ok(net) = entry.parse::<IpNet>() {
            input.networks.push(net.trunc());
        } else {
            input.names.push(normalize_domain(entry));
        }
        line.clear();
    }

    let parsed = input.names.len() + input.networks.len();
    input.names.sort_unstable();
    input.names.dedup();
    input.networks.sort_unstable();
    input.networks.dedup();
    for net in &input.networks {
        if net.prefix_len() == net.max_prefix_len() {
            metrics.add_passthrough_ip();
        } else {
            metrics.add_passthrough_cidr();
        }
    }

    let duplicates = parsed - input.names.len() - input.networks.len();
    metrics.add_duplicate_entries_removed(duplicates as u64);
    if duplicates > 0 {
        tracing::debug!("removed {duplicates} duplicate entries");
    }
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Input {
        parse_lines(text.as_bytes(), &Metrics::new()).unwrap()
    }

    fn input(names: &[&str], networks: &[&str]) -> Input {
        Input {
            names: names.iter().map(|&name| name.to_owned()).collect(),
            networks: networks.iter().map(|net| net.parse().unwrap()).collect(),
        }
    }

    /// Confirms that entries are classified, and that comments, blank lines and
    /// surrounding whitespace are ignored, including Windows line endings.
    #[test]
    fn test_parse_mixed_input() {
        let text = "\
# header comment
example.com
  example.org # comment

\t \n192.0.2.1#no space
198.51.100.0/24\r
  # indented comment
2001:db8::1
2001:db8:1::/48
last.example.net";
        assert_eq!(
            parse(text),
            input(
                &["example.com", "example.org", "last.example.net"],
                &[
                    "192.0.2.1/32",
                    "198.51.100.0/24",
                    "2001:db8::1/128",
                    "2001:db8:1::/48"
                ]
            )
        );
    }

    #[test]
    fn test_parse_input_without_entries() {
        for text in ["", "\n   \n\t\n", "# comment\n  # indented\n#\n"] {
            assert_eq!(parse(text), Input::default(), "{text:?}");
        }
    }

    /// Confirms that different ways to write an entry are duplicates.
    #[test]
    fn test_equivalent_entries_are_duplicates() {
        let metrics = Metrics::new();
        let text = "Example.COM\nexample.com.\nexample.com\n\
                    192.0.2.1\n192.0.2.1/32\n198.51.100.9/24\n198.51.100.0/24\n";
        let result = parse_lines(text.as_bytes(), &metrics).unwrap();
        assert_eq!(
            result,
            input(&["example.com"], &["192.0.2.1/32", "198.51.100.0/24"])
        );
        assert_eq!(metrics.duplicate_entries_removed(), 4);
    }

    /// Confirms that a domain and its subdomain are different names, and that
    /// a network and the networks inside it are different entries.
    #[test]
    fn test_related_entries_are_not_duplicates() {
        let result = parse("example.com\nwww.example.com\n10.0.0.0/8\n10.0.0.0/16\n");
        assert_eq!(result.names.len(), 2);
        assert_eq!(result.networks.len(), 2);
    }

    #[test]
    fn test_invalid_utf8_is_an_error() {
        assert!(parse_lines(&b"example.com\n\xff\n"[..], &Metrics::new()).is_err());
    }
}
