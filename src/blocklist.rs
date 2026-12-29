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

/// Returns the smallest exclusion that contains `net`, or `None`.
///
/// `excluded` must be sorted.
fn find_exclusion(excluded: &[Row], net: IpNet) -> Option<&Row> {
    (0..=net.prefix_len()).rev().find_map(|prefix_len| {
        let candidate = IpNet::new(net.addr(), prefix_len).ok()?.trunc();
        let first = excluded.partition_point(|row| row.net < candidate);
        excluded.get(first).filter(|row| row.net == candidate)
    })
}

/// Returns the exclusions equal to or inside `net`. `excluded` must be sorted.
fn exclusions_inside(excluded: &[Row], net: IpNet) -> &[Row] {
    let start = excluded.partition_point(|row| row.net < net);
    let len = excluded[start..].partition_point(|row| net.contains(&row.net));
    &excluded[start..start + len]
}

/// Splits `net` into the largest networks that are fully excluded or not
/// excluded at all, and passes each one to `add`.
///
/// `excluded` must be sorted and contain only exclusions inside `net`. Each one
/// adds at most as many parts as there are bits between the prefix lengths.
fn split_network(net: IpNet, excluded: &[Row], add: &mut impl FnMut(IpNet)) {
    // The first exclusion is the largest one that starts at its address.
    if excluded.first().is_none_or(|row| row.net == net) {
        add(net);
        return;
    }
    let halves = net.subnets(net.prefix_len() + 1);
    for half in halves.expect("a network with something inside has two halves") {
        split_network(half, exclusions_inside(excluded, half), add);
    }
}

/// Formats a network, leaving out the prefix length of a single address.
fn format_net(net: IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

/// Formats the sources of equal rows: names, then networks that were split,
/// then the entry itself if it was listed directly.
fn format_sources(rows: &[Row], names: &[String], split: &[String], net: &str) -> String {
    rows.iter()
        .map(|row| {
            let source = row.source as usize;
            let name = names.get(source);
            name.or_else(|| split.get(source - names.len()))
                .map_or(net, String::as_str)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Writes the blocklist, sorted by address, one line per address or network.
///
/// - Networks that contain exclusions are split into parts around them.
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

    // Networks to split are replaced by their parts, whose source is a position
    // in `split`, counted from the end of `names`.
    let mut split: Vec<String> = Vec::new();
    let mut parts: Vec<Row> = Vec::new();
    blocked.retain(|row| {
        let inside = exclusions_inside(&excluded, row.net);
        if inside.is_empty() || find_exclusion(&excluded, row.net).is_some() {
            return true;
        }
        let source = (names.len() + split.len()) as u32;
        split.push(format_net(row.net));
        split_network(row.net, inside, &mut |net| parts.push(Row { net, source }));
        metrics.add_split_network();
        false
    });
    blocked.append(&mut parts);
    blocked.sort_unstable();

    // The last active entry. Networks never overlap partially, so an entry is
    // covered only if this one contains it.
    let mut active: Option<IpNet> = None;

    for rows in blocked.chunk_by(|a, b| a.net == b.net) {
        let net = rows[0].net;
        let text = format_net(net);
        let sources = format_sources(rows, names, &split, &text);
        // Parts of a split network are not duplicates of a listed entry.
        let is_part =
            |row: &&Row| (names.len()..names.len() + split.len()).contains(&(row.source as usize));
        let listed = rows.len() - rows.iter().filter(is_part).count();
        metrics.record_duplicate_ips_collapsed(listed.saturating_sub(1) as u64);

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

    /// Prints a blocklist of directly listed entries, with one reason for all
    /// exclusions, and collapses the column padding.
    fn print_listed(listed: &[&str], excluded: &[&str]) -> Vec<String> {
        let listed: Vec<Row> = listed.iter().map(|n| row(n, LISTED_DIRECTLY)).collect();
        let excluded: Vec<Row> = excluded.iter().map(|n| row(n, 0)).collect();
        print(&listed, &[], &excluded, &[reason("x", "")])
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect()
    }

    /// Confirms that an excluded network, not only an address, is left out, and
    /// that an exclusion inside another one makes no difference.
    #[test]
    fn test_split_around_a_network() {
        assert_eq!(
            print_listed(
                &["192.0.2.0/24"],
                &["192.0.2.64/26", "192.0.2.70", "192.0.2.64/28"]
            ),
            [
                "192.0.2.0/26 # 192.0.2.0/24",
                "# 192.0.2.64/26 - excluded: x (192.0.2.0/24)",
                "192.0.2.128/25 # 192.0.2.0/24",
            ]
        );
    }

    /// Confirms that a network inside an exclusion is excluded whole, even if a
    /// smaller exclusion is inside it.
    #[test]
    fn test_network_inside_an_exclusion_is_not_split() {
        assert_eq!(
            print_listed(&["192.0.2.0/25"], &["192.0.2.0/24", "192.0.2.1"]),
            ["# 192.0.2.0/25 - excluded: x (192.0.2.0/25)"]
        );
    }

    /// Confirms that when networks inside each other are split, each part is one
    /// line that shows both.
    #[test]
    fn test_split_of_nested_networks() {
        assert_eq!(
            print_listed(&["192.0.2.0/30", "192.0.2.0/31"], &["192.0.2.1"]),
            [
                "192.0.2.0 # 192.0.2.0/30, 192.0.2.0/31",
                "# 192.0.2.1 - excluded: x (192.0.2.0/30, 192.0.2.0/31)",
                "192.0.2.2/31 # 192.0.2.0/30",
            ]
        );
    }

    /// Confirms the number of lines at the extremes: one for each prefix length
    /// between the network and the excluded address.
    #[test]
    fn test_split_size() {
        for (net, excluded, parts) in [
            ("0.0.0.0/0", "192.0.2.1", 32),
            ("0.0.0.0/0", "255.255.255.255", 32),
            ("::/0", "2001:db8::1", 128),
            ("2001:db8::/32", "2001:db8::", 96),
        ] {
            let lines = print_listed(&[net], &[excluded]);
            assert_eq!(lines.len(), parts + 1, "{net}");
            let commented = lines.iter().filter(|line| line.starts_with('#')).count();
            assert_eq!(commented, 1, "{net}");
        }
    }

    /// Tries every combination of listed and excluded networks within a /30, and
    /// checks each address against a direct reading of the rules: it is blocked
    /// by one line if a listed entry contains it and no exclusion does, and by
    /// none otherwise.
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
                let contains_ip = |r: &Row| r.net.contains(&ip);
                let expected = listed.iter().any(contains_ip) && !excluded.iter().any(contains_ip);
                let lines = active.iter().filter(|net| net.contains(&ip)).count();
                assert_eq!(lines, usize::from(expected), "{ip}\n{excluded:?}\n{output}");
            }
        }
    }
}
