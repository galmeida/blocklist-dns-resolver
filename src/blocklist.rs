//! Compares the entries to block with the exclusions and prints the blocklist

use std::io::{self, Write};
use std::net::IpAddr;

use ipnet::IpNet;

use crate::exclusion::ExclusionReason;
use crate::metrics::Metrics;

/// Source of a [`Row`] that was listed directly as an IP address or network.
pub const LISTED_DIRECTLY: u32 = u32::MAX;

/// Column where the comment starts: the maximum display width of an IPv6 address.
const COMMENT_COLUMN: usize = 39;

/// An address or network, and where it came from.
///
/// `source` is a position in a list of names or exclusion reasons. Rows are
/// kept small because there is one for each address of each name. They sort by
/// network, and a network sorts before the networks and addresses inside it.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Row {
    pub net: IpNet,
    pub source: u32,
}

impl Row {
    /// Creates a row for a single address, stored as a `/32` or `/128`.
    pub fn from_ip(ip: IpAddr, source: u32) -> Self {
        Self {
            net: IpNet::from(ip),
            source,
        }
    }
}

/// Returns the exclusion that applies to `net`, or `None`.
///
/// The smallest exclusion that contains `net` is preferred. Otherwise, a
/// network is excluded whole if it contains an excluded address or network.
/// `excluded` must be sorted.
fn find_exclusion(excluded: &[Row], net: IpNet) -> Option<&Row> {
    let containing = (0..=net.prefix_len()).rev().find_map(|prefix_len| {
        let candidate = IpNet::new(net.addr(), prefix_len).ok()?.trunc();
        let first = excluded.partition_point(|row| row.net < candidate);
        excluded.get(first).filter(|row| row.net == candidate)
    });
    containing.or_else(|| {
        // Networks inside `net` sort directly after it.
        let next = excluded.partition_point(|row| row.net <= net);
        excluded.get(next).filter(|row| net.contains(&row.net))
    })
}

/// Formats a network, leaving out the prefix length of a single address.
fn format_net(net: IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

/// Formats the sources of equal rows: names, then the entry itself if it was
/// listed directly.
fn format_sources(rows: &[Row], names: &[String], net: &str) -> String {
    rows.iter()
        .map(|row| names.get(row.source as usize).map_or(net, String::as_str))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Writes the blocklist, sorted by address, one line per address or network.
///
/// - Excluded entries are commented out with the exclusion that applies.
/// - Entries inside an active network are commented out with that network.
/// - Equal entries become one line with all their sources.
///
/// Sources in `blocked` refer to `names`, and sources in `excluded` to
/// `reasons`. When equal exclusions apply, the first reason is reported.
pub fn write_blocklist(
    out: &mut impl Write,
    mut blocked: Vec<Row>,
    names: &[String],
    mut excluded: Vec<Row>,
    reasons: &[ExclusionReason],
    metrics: &Metrics,
) -> io::Result<()> {
    blocked.sort_unstable();
    blocked.dedup();
    excluded.sort_unstable();

    // The last active entry. Networks never overlap partially, so an entry is
    // covered only if this one contains it.
    let mut active: Option<IpNet> = None;

    for rows in blocked.chunk_by(|a, b| a.net == b.net) {
        let net = rows[0].net;
        let text = format_net(net);
        let sources = format_sources(rows, names, &text);
        metrics.record_duplicate_ips_collapsed(rows.len() as u64 - 1);

        if let Some(exclusion) = find_exclusion(&excluded, net) {
            let reason = &reasons[exclusion.source as usize];
            metrics.record_excluded_line(reason);
            write!(out, "# {text} - excluded: {} ({sources})", reason.entry)?;
            if !reason.comment.is_empty() {
                write!(out, " [{}]", reason.comment)?;
            }
            writeln!(out)?;
        } else if let Some(network) = active.filter(|active| active.contains(&net)) {
            metrics.add_covered_line();
            writeln!(out, "# {text} - covered by {network} ({sources})")?;
        } else {
            active = Some(net);
            writeln!(out, "{text:<COMMENT_COLUMN$} # {sources}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(net: &str, source: u32) -> Row {
        let net = net
            .parse()
            .unwrap_or_else(|_| IpNet::from(net.parse::<IpAddr>().unwrap()));
        Row { net, source }
    }

    fn reason(entry: &str, comment: &str) -> ExclusionReason {
        ExclusionReason {
            entry: entry.to_owned(),
            comment: comment.to_owned(),
            is_name: false,
        }
    }

    fn print(
        blocked: &[Row],
        names: &[&str],
        excluded: &[Row],
        reasons: &[ExclusionReason],
    ) -> String {
        let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
        let mut out = Vec::new();
        write_blocklist(
            &mut out,
            blocked.to_vec(),
            &names,
            excluded.to_vec(),
            reasons,
            &Metrics::new(),
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Confirms the layout of active lines: the entry padded to the comment
    /// column, then its sources.
    #[test]
    fn test_active_lines() {
        assert_eq!(
            print(
                &[
                    row("192.0.2.1", 0),
                    row("192.0.2.1", 1),
                    row("2001:db8::/32", LISTED_DIRECTLY)
                ],
                &["a.example.com", "b.example.com"],
                &[],
                &[]
            ),
            "192.0.2.1                               # a.example.com, b.example.com\n\
             2001:db8::/32                           # 2001:db8::/32\n"
        );
    }

    /// Confirms that an entry wider than the column is not cut.
    #[test]
    fn test_long_entry_is_not_cut() {
        let net = "2001:db8:1111:2222:3333:4444:5555:6660/124";
        assert_eq!(
            print(&[row(net, LISTED_DIRECTLY)], &[], &[], &[]),
            format!("{net} # {net}\n")
        );
    }

    /// Confirms the layout of excluded lines, with and without a comment.
    #[test]
    fn test_excluded_lines() {
        assert_eq!(
            print(
                &[row("192.0.2.1", 0), row("2001:db8::1", 0)],
                &["a.example.com"],
                &[row("192.0.2.0/24", 0), row("2001:db8::1", 1)],
                &[reason("192.0.2.0/24", "CDN"), reason("2001:db8::1", "")]
            ),
            "# 192.0.2.1 - excluded: 192.0.2.0/24 (a.example.com) [CDN]\n\
             # 2001:db8::1 - excluded: 2001:db8::1 (a.example.com)\n"
        );
    }

    /// Confirms that the first of several equal exclusions is reported.
    #[test]
    fn test_first_of_equal_exclusions_is_reported() {
        let output = print(
            &[row("192.0.2.1", LISTED_DIRECTLY)],
            &[],
            &[row("192.0.2.1", 1), row("192.0.2.1", 0)],
            &[reason("first", ""), reason("second", "")],
        );
        assert!(output.contains("excluded: first "), "{output}");
    }

    /// Confirms that IPv4 exclusions never apply to IPv6 entries or the reverse.
    #[test]
    fn test_address_families_are_separate() {
        let output = print(
            &[
                row("192.0.2.1", LISTED_DIRECTLY),
                row("2001:db8::1", LISTED_DIRECTLY),
            ],
            &[],
            &[row("::/0", 0)],
            &[reason("::/0", "")],
        );
        assert!(output.starts_with("192.0.2.1 "), "{output}");
        assert!(
            output.contains("# 2001:db8::1 - excluded: ::/0"),
            "{output}"
        );
    }

    /// Tries every combination of listed and excluded networks within a /30, and
    /// checks each address against a direct reading of the rules: it is blocked
    /// by one line if a listed entry that does not overlap any exclusion
    /// contains it, and by none otherwise.
    #[test]
    fn test_every_combination_of_a_small_network() {
        let nets: Vec<Row> = [
            "192.0.2.0/30",
            "192.0.2.0/31",
            "192.0.2.2/31",
            "192.0.2.0",
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
        ]
        .map(|net| row(net, LISTED_DIRECTLY))
        .to_vec();
        let subset = |bits: u32, source| -> Vec<Row> {
            let chosen = nets.iter().enumerate().filter(|(i, _)| bits >> i & 1 == 1);
            chosen.map(|(_, r)| Row { source, ..*r }).collect()
        };

        for (listed, excluded) in (0..128).flat_map(|l| (0..128).map(move |e| (l, e))) {
            let listed = subset(listed, LISTED_DIRECTLY);
            let excluded = subset(excluded, 0);
            let output = print(&listed, &[], &excluded, &[reason("excluded", "")]);
            let active: Vec<IpNet> = output
                .lines()
                .filter(|line| !line.starts_with('#'))
                .map(|line| row(line.split(' ').next().unwrap(), 0).net)
                .collect();

            for host in 0..4 {
                let ip = IpAddr::from([192, 0, 2, host]);
                let expected = listed.iter().any(|r| {
                    let overlaps = |ex: &Row| ex.net.contains(&r.net) || r.net.contains(&ex.net);
                    r.net.contains(&ip) && !excluded.iter().any(overlaps)
                });
                let lines = active.iter().filter(|net| net.contains(&ip)).count();
                assert_eq!(lines, usize::from(expected), "{ip}\n{excluded:?}\n{output}");
            }
        }
    }
}
