//! End-to-end tests of the processing pipeline against a local DNS server.

use std::collections::HashMap;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use hickory_resolver::proto::op::{Message, OpCode, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use tempfile::NamedTempFile;

/// What the DNS server does with a query.
enum Reply {
    Records(Vec<RData>),
    Error(ResponseCode),
    /// Asks the client to use TCP, which this server refuses.
    Truncated,
    Nothing,
}

/// Decides the reply to the `nth` query (from 1) for a name and record type.
///
/// Names that exist have no records of the types not listed here.
fn reply(name: &str, record_type: RecordType, nth: u8) -> Reply {
    let a = |a, b, c, d| Reply::Records(vec![RData::A(A::new(a, b, c, d))]);
    let aaaa = |last| {
        let address = AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last);
        Reply::Records(vec![RData::AAAA(address)])
    };
    match (name, record_type) {
        ("a.example.com.", RecordType::A) => a(192, 0, 2, 10),
        ("b.example.com.", RecordType::A) => a(198, 51, 100, 7),
        ("c.example.net." | "shared.example.com.", RecordType::A) => a(203, 0, 113, 5),
        // A different address in every answer.
        ("rotating.example.net.", RecordType::A) => a(198, 18, 0, nth),
        // Two addresses, one at a time.
        ("pair.example.net.", RecordType::A) => a(198, 18, 1, 2 - nth % 2),
        // Like rotating, but its answers may be cached for a minute.
        ("cached.example.net.", RecordType::A) => a(198, 18, 2, nth),
        // One of the two address lookups fails.
        ("aaaa-fails.example.net.", RecordType::A) => a(198, 51, 100, 9),
        ("aaaa-fails.example.net.", RecordType::AAAA) => Reply::Error(ResponseCode::ServFail),
        ("a-fails.example.net.", RecordType::A) => Reply::Error(ResponseCode::ServFail),
        ("a-fails.example.net.", RecordType::AAAA) => aaaa(9),
        // The server contradicts itself, but it does answer.
        ("contradictory.example.net.", RecordType::A) => a(198, 51, 100, 9),
        ("contradictory.example.net.", RecordType::AAAA) => Reply::Error(ResponseCode::NXDomain),
        // The first AAAA query is lost.
        ("flaky.example.net.", RecordType::A) => a(198, 51, 100, 8),
        ("flaky.example.net.", RecordType::AAAA) if nth == 1 => Reply::Nothing,
        ("flaky.example.net.", RecordType::AAAA) => aaaa(8),
        // The AAAA lookup fails more often than hickory-resolver itself retries.
        ("unstable.example.net.", RecordType::A) => a(198, 51, 100, 8),
        ("unstable.example.net.", RecordType::AAAA) if nth <= 3 => Reply::Truncated,
        ("unstable.example.net.", RecordType::AAAA) => aaaa(8),
        // Aliases. The address lookups get only the CNAME record, and the
        // CNAME lookup itself fails.
        ("alias.example.net." | "bad-alias.example.net.", RecordType::CNAME) => {
            Reply::Error(ResponseCode::ServFail)
        }
        ("alias.example.net.", _) => cname("target.example.net."),
        ("bad-alias.example.net.", _) => cname("aaaa-fails.example.net."),
        ("target.example.net.", RecordType::A) => a(198, 51, 100, 6),
        ("target.example.net.", RecordType::AAAA) => aaaa(6),
        // An alias whose target disappears after its address was found.
        ("moved.example.net.", _) => cname("gone.example.net."),
        ("gone.example.net.", RecordType::A) if nth == 1 => a(198, 51, 100, 11),
        ("gone.example.net.", RecordType::A) => Reply::Error(ResponseCode::NXDomain),
        (name, _) if name.starts_with("missing.") => Reply::Error(ResponseCode::NXDomain),
        _ => Reply::Records(Vec::new()),
    }
}

fn cname(target: &str) -> Reply {
    let target = Name::from_ascii(target).unwrap();
    Reply::Records(vec![RData::CNAME(CNAME(target))])
}

/// Starts a DNS server that answers as decided by [`reply`]. The TTL is 0, so
/// that answers are not cached, except for `cached.example.net`.
fn spawn_dns_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut counts: HashMap<(String, RecordType), u8> = HashMap::new();
        while let Ok((len, client)) = socket.recv_from(&mut buf) {
            let request = Message::from_vec(&buf[..len]).unwrap();
            let query = request.queries[0].clone();
            let name = query.name().to_ascii().to_lowercase();
            let record_type = query.query_type();
            let nth = counts.entry((name.clone(), record_type)).or_default();
            *nth += 1;

            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            let ttl = if name == "cached.example.net." { 60 } else { 0 };
            match reply(&name, record_type, *nth) {
                Reply::Records(records) => {
                    for data in records {
                        response.add_answer(Record::from_rdata(query.name().clone(), ttl, data));
                    }
                }
                Reply::Error(code) => {
                    response.metadata.response_code = code;
                }
                Reply::Truncated => {
                    response.metadata.truncation = true;
                }
                Reply::Nothing => continue,
            }
            socket.send_to(&response.to_vec().unwrap(), client).unwrap();
        }
    });
    addr
}

/// Runs the tool with the given arguments, stdin and exclusion file content.
fn run(args: &[&str], input: &str, exclusions: Option<&str>) -> Output {
    let server = spawn_dns_server().to_string();
    let mut command = Command::new(env!("CARGO_BIN_EXE_blocklist-dns-resolver"));
    command.args(["--server", &server]).args(args);

    let mut file = NamedTempFile::new().unwrap();
    if let Some(content) = exclusions {
        file.write_all(content.as_bytes()).unwrap();
        command.arg("--exclude").arg(file.path());
    }

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The tool may exit without reading stdin; a broken pipe is fine then.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

/// Runs the tool on a list and returns its output lines, with runs of spaces
/// collapsed so that the column padding does not matter.
fn lines(input: &str, exclusions: Option<&str>) -> Vec<String> {
    lines_with(&[], input, exclusions)
}

/// Like [`lines`], with extra arguments.
fn lines_with(args: &[&str], input: &str, exclusions: Option<&str>) -> Vec<String> {
    String::from_utf8(run(args, input, exclusions).stdout)
        .unwrap()
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// An address listed directly and also resolved from a name is one line.
#[test]
fn test_raw_and_resolved_address_is_one_line() {
    assert_eq!(
        lines("192.0.2.10\na.example.com\n", None),
        ["192.0.2.10 # a.example.com, 192.0.2.10"]
    );
}

/// Entries inside a listed network are commented out with that network.
#[test]
fn test_entries_inside_a_network_are_covered() {
    assert_eq!(
        lines(
            "198.51.100.0/24\n198.51.100.0/25\n198.51.100.9\nb.example.com\n",
            None
        ),
        [
            "198.51.100.0/24 # 198.51.100.0/24",
            "# 198.51.100.0/25 - covered by 198.51.100.0/24 (198.51.100.0/25)",
            "# 198.51.100.7 - covered by 198.51.100.0/24 (b.example.com)",
            "# 198.51.100.9 - covered by 198.51.100.0/24 (198.51.100.9)",
        ]
    );
}

/// The same address or network written in different ways is one line.
#[test]
fn test_equivalent_forms_are_one_line() {
    assert_eq!(
        lines(
            "192.0.2.1\n192.0.2.1/32\n198.51.100.9/24\n198.51.100.0/24\n",
            None
        ),
        ["192.0.2.1 # 192.0.2.1", "198.51.100.0/24 # 198.51.100.0/24"]
    );
}

/// The output is sorted by address, IPv4 first, whatever the input order.
#[test]
fn test_output_is_sorted() {
    assert_eq!(
        lines("2001:db8::1\n203.0.113.9\n192.0.2.200\n192.0.2.3\n", None),
        [
            "192.0.2.3 # 192.0.2.3",
            "192.0.2.200 # 192.0.2.200",
            "203.0.113.9 # 203.0.113.9",
            "2001:db8::1 # 2001:db8::1",
        ]
    );
}

/// A wildcard exclusion also applies to raw entries with the same address.
#[test]
fn test_wildcard_exclusion_reaches_raw_address() {
    assert_eq!(
        lines(
            "203.0.113.5\nc.example.net\n",
            Some("*.example.net # CDN\n")
        ),
        ["# 203.0.113.5 - excluded: *.example.net (c.example.net, 203.0.113.5) [CDN]"]
    );
}

/// A wildcard exclusion also splits raw networks that contain the address.
#[test]
fn test_wildcard_exclusion_reaches_raw_network() {
    assert_eq!(
        lines("203.0.113.4/30\nc.example.net\n", Some("*.example.net\n")),
        [
            "203.0.113.4 # 203.0.113.4/30",
            "# 203.0.113.5 - excluded: *.example.net (c.example.net, 203.0.113.4/30)",
            "203.0.113.6/31 # 203.0.113.4/30",
        ]
    );
}

/// An address shared by an excluded name and another listed name is excluded.
#[test]
fn test_shared_address_is_excluded_for_every_name() {
    assert_eq!(
        lines(
            "shared.example.com\nc.example.net\n",
            Some("*.example.net\n")
        ),
        ["# 203.0.113.5 - excluded: *.example.net (c.example.net, shared.example.com)"]
    );
}

/// A name in both the input and the exclusion file is resolved once, so an
/// address that changes between answers cannot get past the exclusion.
#[test]
fn test_excluded_name_with_rotating_addresses_stays_excluded() {
    let output = lines_with(
        &["--exclude-confirm-queries", "0"],
        "rotating.example.net\na.example.com\n",
        Some("rotating.example.net\n"),
    );
    assert_eq!(output.len(), 2, "{output:?}");
    assert_eq!(output[0], "192.0.2.10 # a.example.com");
    assert!(
        output[1].starts_with("# 198.18.0."),
        "excluded name must not be active: {output:?}"
    );
}

/// The reported exclusion is the closest match, whatever the file order.
#[test]
fn test_closest_exclusion_is_reported() {
    assert_eq!(
        lines(
            "c.example.net\n192.0.2.10\n",
            Some("*.example.net\nc.example.net\n192.0.2.0/24\n192.0.2.10\n")
        ),
        [
            "# 192.0.2.10 - excluded: 192.0.2.10 (192.0.2.10)",
            "# 203.0.113.5 - excluded: c.example.net (c.example.net)",
        ]
    );
}

/// A network that contains an excluded address is split into the largest
/// networks that leave it out. Each covers the entries inside it as usual.
#[test]
fn test_network_is_split_around_an_exclusion() {
    let input = "198.51.100.0/24\nb.example.com\n";
    let output = run(&[], input, Some("198.51.100.5 # shared CDN\n"));
    let lines: Vec<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        lines,
        [
            "198.51.100.0/30 # 198.51.100.0/24",
            "198.51.100.4 # 198.51.100.0/24",
            "# 198.51.100.5 - excluded: 198.51.100.5 (198.51.100.0/24) [shared CDN]",
            "198.51.100.6/31 # 198.51.100.0/24",
            "# 198.51.100.7 - covered by 198.51.100.6/31 (b.example.com)",
            "198.51.100.8/29 # 198.51.100.0/24",
            "198.51.100.16/28 # 198.51.100.0/24",
            "198.51.100.32/27 # 198.51.100.0/24",
            "198.51.100.64/26 # 198.51.100.0/24",
            "198.51.100.128/25 # 198.51.100.0/24",
        ]
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("\nSplit:     1 networks\n"), "{stderr}");
}

/// A final dot is accepted, in the input and in the exclusion file.
#[test]
fn test_final_dot_is_accepted() {
    assert_eq!(
        lines("a.example.com.\nA.example.com\n", None),
        ["192.0.2.10 # a.example.com"]
    );
    assert_eq!(
        lines("c.example.net\n", Some("c.example.net.\n")),
        ["# 203.0.113.5 - excluded: c.example.net. (c.example.net)"]
    );
    assert_eq!(
        lines("c.example.net.\n", Some("*.example.net.\n")),
        ["# 203.0.113.5 - excluded: *.example.net. (c.example.net)"]
    );
}

/// A name in the exclusion file that does not resolve stops the run: printing
/// a blocklist without that exclusion could block what it protects.
#[test]
fn test_unresolvable_exclusion_stops_the_run() {
    let output = run(&[], "192.0.2.1\n", Some("missing.example.org\n"));
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("failed to resolve exclusion domain 'missing.example.org'"));
    // The container uses this line to tell that the run completed.
    assert!(!stderr.contains("Resolved:"));
}

/// An input name that matches a wildcard but does not resolve is only a failure
/// of that name.
#[test]
fn test_unresolvable_wildcard_match_does_not_stop_the_run() {
    let output = run(
        &[],
        "missing.example.org\na.example.com\n",
        Some("*.example.org\n"),
    );
    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("192.0.2.10 "), "{stdout}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Failed:    1 input domains (1 DNS server)"));
}

/// The summary counts merged and covered entries.
#[test]
fn test_summary_counts_merged_and_covered_entries() {
    let output = run(
        &[],
        "192.0.2.10\na.example.com\n198.51.100.0/24\nb.example.com\n",
        None,
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Resolved:  2 domains, 2 IPs"), "{stderr}");
    assert!(stderr.contains("1 duplicate IPs collapsed"), "{stderr}");
    assert!(stderr.contains("Covered:   1 entries"), "{stderr}");
    assert!(stderr.contains("Passthrough: 1 IPs, 1 CIDRs"), "{stderr}");
}

/// A domain given as an argument follows the same rules as a list.
#[test]
fn test_single_domain_uses_exclusions() {
    let output = run(&["c.example.net"], "", Some("*.example.net # CDN\n"));
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "# 203.0.113.5 - excluded: *.example.net (c.example.net) [CDN]\n"
    );
}

/// Checks that a run stops because `exclusion` could not be fully resolved,
/// and that the message contains `reason`.
fn assert_exclusion_stops_the_run(exclusion: &str, reason: &str) {
    let output = run(&[], "192.0.2.1\n", Some(exclusion));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(output.stdout.is_empty());
    let message = format!("failed to resolve exclusion domain '{exclusion}'");
    assert!(stderr.contains(&message), "{stderr}");
    assert!(stderr.contains(reason), "{stderr}");
    assert!(!stderr.contains("Resolved:"), "{stderr}");
}

/// If one address lookup of an excluded name fails, some of its addresses are
/// unknown and could be blocked.
#[test]
fn test_half_failed_exclusion_stops_the_run() {
    assert_exclusion_stops_the_run("aaaa-fails.example.net", "AAAA lookup failed");
    assert_exclusion_stops_the_run("a-fails.example.net", "A lookup failed");
}

/// The same applies when the lookup fails for the target of an alias.
#[test]
fn test_half_failed_exclusion_alias_stops_the_run() {
    assert_exclusion_stops_the_run("bad-alias.example.net", "AAAA lookup failed");
}

/// An answer without records is not a failure: many names have no IPv6 address.
#[test]
fn test_exclusion_without_ipv6_address_works() {
    for (name, address) in [
        ("b.example.com", "198.51.100.7"),
        ("contradictory.example.net", "198.51.100.9"),
    ] {
        let output = run(&[], address, Some(name));
        assert_eq!(output.status.code(), Some(0), "{name}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.starts_with(&format!("# {address} - excluded")),
            "{name}"
        );
    }
}

/// A temporary failure does not stop the run, and all addresses are excluded.
fn assert_exclusion_is_retried(name: &str) {
    let input = "198.51.100.8\n2001:db8::8\n";
    let output = run(&[], input, Some(name));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "# 198.51.100.8 - excluded: {name} (198.51.100.8)\n\
             # 2001:db8::8 - excluded: {name} (2001:db8::8)\n"
        )
    );
}

/// The query is sent again after a short wait.
#[test]
fn test_exclusion_survives_a_lost_packet() {
    assert_exclusion_is_retried("flaky.example.net");
}

#[test]
fn test_half_failed_exclusion_is_retried() {
    assert_exclusion_is_retried("unstable.example.net");
}

/// The address lookups follow aliases themselves, so all addresses are known
/// even if the separate CNAME lookup fails.
#[test]
fn test_failed_cname_lookup_loses_no_addresses() {
    assert_eq!(
        lines("alias.example.net\n", None),
        [
            "198.51.100.6 # alias.example.net",
            "2001:db8::6 # alias.example.net"
        ]
    );
}

/// A half-failed input name keeps the addresses that were found, with a
/// warning, whether or not a wildcard excludes it.
#[test]
fn test_half_failed_input_name_keeps_its_addresses() {
    for (exclusions, expected) in [
        (None, "198.51.100.9 "),
        (Some("*.example.net"), "# 198.51.100.9 - excluded"),
    ] {
        let args = ["--log-level", "warn"];
        let output = run(&args, "aaaa-fails.example.net\n", exclusions);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.starts_with(expected), "{stdout}");
        let warning = "incomplete result for 'aaaa-fails.example.net': AAAA lookup failed";
        assert!(stderr.contains(warning), "{stderr}");
        assert!(!stderr.contains("Failed:"), "{stderr}");
    }
}

/// If a separate lookup of an alias target fails, the addresses found through
/// the alias are kept, with a warning that shows the chain once.
#[test]
fn test_failed_alias_target_is_a_warning() {
    let output = run(&["--log-level", "warn"], "moved.example.net\n", None);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(output.stdout.starts_with(b"198.51.100.11 "), "{stderr}");
    let warning = "failed to resolve CNAME target 'gone.example.net' for 'moved.example.net' \
                   (chain: moved.example.net → gone.example.net)";
    assert!(stderr.contains(warning), "{stderr}");
}

/// A name with addresses of only one type is normal and logs nothing.
#[test]
fn test_missing_address_type_is_not_a_warning() {
    let input = "b.example.com\ncontradictory.example.net\n";
    let output = run(&["--log-level", "warn"], input, None);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(stderr.starts_with("Resolved:"), "{stderr}");
}

/// Writes a cache file with addresses last seen some minutes ago.
fn cache_file(entries: &[(&str, &str, u64)]) -> NamedTempFile {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "# blocklist-dns-resolver cache 1").unwrap();
    for (name, address, minutes) in entries {
        let last_seen = now.as_secs() - minutes * 60;
        writeln!(file, "{name} {address} {last_seen}").unwrap();
    }
    file
}

/// Runs the tool with a cache file and returns its output lines.
fn lines_with_cache(cache: &NamedTempFile, input: &str, exclusions: Option<&str>) -> Vec<String> {
    let path = cache.path().to_str().unwrap();
    lines_with(&["--cache", path], input, exclusions)
}

const HOUR: u64 = 60;
const DAY: u64 = 24 * HOUR;

/// An excluded name is queried until no new address appears, so that an
/// address missing from the first answer is excluded too.
#[test]
fn test_excluded_name_is_queried_until_confirmed() {
    let output = run(&[], "198.18.1.1\n198.18.1.2\n", Some("pair.example.net\n"));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout,
        "# 198.18.1.1 - excluded: pair.example.net (198.18.1.1)\n\
         # 198.18.1.2 - excluded: pair.example.net (198.18.1.2)\n"
    );
    let summary = String::from_utf8(output.stderr).unwrap();
    let line = "Exclude queries: 6 for 1 names (6.0 per name), 1 extra addresses, longest gap 0, 0 at maximum\n";
    assert!(summary.contains(line), "{summary}");
}

/// Input names that match a wildcard exclusion use the exclude settings.
#[test]
fn test_wildcard_match_uses_the_exclude_queries() {
    let args = ["--exclude-max-queries", "3", "--input-max-queries", "2"];
    let output = lines_with(&args, "rotating.example.net\n", Some("*.example.net\n"));
    assert_eq!(output.len(), 3, "{output:?}");
}

/// Names to block are queried once, unless confirm queries are requested.
#[test]
fn test_input_queries() {
    let input = "rotating.example.net\n";
    assert_eq!(lines(input, None).len(), 1);
    let args = ["--input-confirm-queries", "1", "--input-max-queries", "3"];
    assert_eq!(lines_with(&args, input, None).len(), 3);
}

/// Repeated queries reach the DNS server even if the answers may be cached.
#[test]
fn test_repeated_queries_are_not_answered_from_a_cache() {
    let args = ["--input-confirm-queries", "1", "--input-max-queries", "3"];
    let output = lines_with(&args, "cached.example.net\n", None);
    assert_eq!(output.len(), 3, "{output:?}");
}

/// A remembered address of an excluded name is still excluded.
#[test]
fn test_remembered_address_stays_excluded() {
    let cache = cache_file(&[("b.example.com", "198.51.100.77", 6 * DAY)]);
    assert_eq!(
        lines_with_cache(&cache, "198.51.100.77\n", Some("b.example.com\n")),
        ["# 198.51.100.77 - excluded: b.example.com (198.51.100.77)"]
    );
}

/// A remembered address of an input name is blocked until its TTL ends.
#[test]
fn test_remembered_address_stays_blocked() {
    let cache = cache_file(&[
        ("b.example.com", "198.51.100.77", 5 * HOUR),
        ("b.example.com", "198.51.100.78", 7 * HOUR),
    ]);
    assert_eq!(
        lines_with_cache(&cache, "b.example.com\n", None),
        [
            "198.51.100.7 # b.example.com",
            "198.51.100.77 # b.example.com"
        ]
    );
}

/// A new exclusion also applies to addresses remembered for a blocked name.
#[test]
fn test_exclusion_wins_over_remembered_address() {
    let cache = cache_file(&[("b.example.com", "192.0.2.10", HOUR)]);
    assert_eq!(
        lines_with_cache(&cache, "b.example.com\n", Some("a.example.com\n")),
        [
            "# 192.0.2.10 - excluded: a.example.com (b.example.com)",
            "198.51.100.7 # b.example.com",
        ]
    );
}

/// Input names that match a wildcard exclusion use the exclude TTL.
#[test]
fn test_wildcard_match_uses_the_exclude_ttl() {
    let cache = cache_file(&[("c.example.net", "203.0.113.77", 6 * DAY)]);
    assert_eq!(
        lines_with_cache(
            &cache,
            "c.example.net\n203.0.113.77\n",
            Some("*.example.net\n")
        ),
        [
            "# 203.0.113.5 - excluded: *.example.net (c.example.net)",
            "# 203.0.113.77 - excluded: *.example.net (c.example.net, 203.0.113.77)",
        ]
    );
}

/// A TTL of 0 turns the cache off for one list only.
#[test]
fn test_zero_ttl_turns_the_cache_off_for_one_list() {
    let cache = cache_file(&[
        ("a.example.com", "192.0.2.77", HOUR),
        ("b.example.com", "198.51.100.77", HOUR),
    ]);
    let path = cache.path().to_str().unwrap();
    let args = ["--cache", path, "--input-cache-ttl", "0"];
    assert_eq!(
        lines_with(
            &args,
            "192.0.2.77\nb.example.com\n",
            Some("a.example.com\n")
        ),
        [
            "# 192.0.2.77 - excluded: a.example.com (192.0.2.77)",
            "198.51.100.7 # b.example.com",
        ]
    );
    let content = std::fs::read_to_string(path).unwrap();
    assert!(content.contains("a.example.com 192.0.2.10 "), "{content}");
    assert!(
        !content.contains("b.example.com 198.51.100.7 "),
        "{content}"
    );
}

/// The addresses of an input name stay blocked if its lookup fails, and the
/// failure is still reported.
#[test]
fn test_failed_input_name_keeps_remembered_addresses() {
    let cache = cache_file(&[("missing.example.com", "192.0.2.77", HOUR)]);
    let args = ["--cache", cache.path().to_str().unwrap()];
    let output = run(&args, "missing.example.com\n", None);
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.starts_with(b"192.0.2.77 "));
    let summary = String::from_utf8(output.stderr).unwrap();
    assert!(summary.contains("Failed:    1 input domains"), "{summary}");
    assert!(
        summary.contains("Input cache:     1 remembered addresses added\n"),
        "{summary}"
    );
}

/// Remembered addresses do not replace the lookup of an excluded name.
#[test]
fn test_failed_exclusion_stops_the_run_despite_the_cache() {
    for name in ["missing.example.com", "aaaa-fails.example.net"] {
        let cache = cache_file(&[(name, "192.0.2.77", HOUR)]);
        let before = std::fs::read(cache.path()).unwrap();
        let args = ["--cache", cache.path().to_str().unwrap()];
        let output = run(&args, "192.0.2.77\n", Some(&format!("{name}\n")));
        assert_eq!(output.status.code(), Some(1), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
        assert_eq!(std::fs::read(cache.path()).unwrap(), before, "{name}");
    }
}

/// The first run creates the cache file, and the next one uses it.
#[test]
fn test_cache_is_used_by_the_next_run() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("cache.txt");
    let args = ["--cache", path.to_str().unwrap()];
    assert_eq!(lines_with(&args, "b.example.com\n", None).len(), 1);

    let old = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, old.replace("198.51.100.7 ", "198.51.100.77 ")).unwrap();
    assert_eq!(lines_with(&args, "b.example.com\n", None).len(), 2);
}

/// A file that is not a cache, given by mistake, is reported and left alone.
#[test]
fn test_other_file_is_not_overwritten() {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(b"*.example.net # CDN\n").unwrap();
    let args = ["--cache", file.path().to_str().unwrap()];
    let output = run(&args, "b.example.com\n", None);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.starts_with(b"198.51.100.7 "));
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(log.contains("cannot read cache file"), "{log}");
    let content = std::fs::read(file.path()).unwrap();
    assert_eq!(content, b"*.example.net # CDN\n");
}

/// The summary shows how long an address was away before it came back.
#[test]
fn test_summary_shows_the_longest_absence() {
    let cache = cache_file(&[
        ("b.example.com", "198.51.100.7", 52 * HOUR),
        ("b.example.com", "198.51.100.77", 2 * HOUR),
    ]);
    let args = ["--cache", cache.path().to_str().unwrap()];
    let output = run(&args, "", Some("b.example.com\n"));
    let summary = String::from_utf8(output.stderr).unwrap();
    let line = "Exclude cache:   1 remembered addresses added, longest absence 52 h\n";
    assert!(summary.contains(line), "{summary}");
}

/// Without the new options, the summary has no lines about them.
#[test]
fn test_summary_without_repeated_queries_and_cache() {
    let output = run(&[], "b.example.com\n", None);
    let summary = String::from_utf8(output.stderr).unwrap();
    assert!(!summary.contains("queries:"), "{summary}");
    assert!(!summary.contains("cache:"), "{summary}");
}
