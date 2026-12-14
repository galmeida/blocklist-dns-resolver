mod cli;
mod error;
mod exclusion;
mod formatter;
mod metrics;
mod records;
mod resolver;
mod stdin_reader;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::Resolver;
use indexmap::IndexMap;
use ipnet::IpNet;
use tokio::sync::Semaphore;
use tracing::Level;
use tracing_subscriber::{filter::Targets, prelude::*};

use crate::cli::LogLevel;
use crate::error::ResolveError;
use crate::exclusion::{matches_wildcard, CidrEntry, ExclusionReason};
use crate::formatter::{format_ip_line, format_passthrough_entry};
use crate::metrics::Metrics;
use crate::resolver::ResolveResult;
use crate::stdin_reader::InputEntry;

/// Aggregates a set of distinct non-zero exit codes into a single exit code.
///
/// - Empty set → 0 (all domains succeeded)
/// - Single element → that code
/// - Multiple elements → `EXIT_MULTIPLE_ERRORS` (5)
pub(crate) fn aggregate_exit_codes(codes: &HashSet<i32>) -> i32 {
    match codes.len() {
        0 => 0,
        1 => *codes.iter().next().unwrap(),
        _ => error::EXIT_MULTIPLE_ERRORS,
    }
}

/// Scans the input domain list against wildcard patterns and returns a map
/// of matched domains to their exclusion reasons.
///
/// Returns an empty map immediately when the wildcards list is empty.
fn build_wildcard_matched_map(
    domains: &[String],
    wildcards: &[(String, String, String)],
    metrics: &Arc<Metrics>,
) -> HashMap<String, ExclusionReason> {
    if wildcards.is_empty() {
        return HashMap::new();
    }
    let mut matched = HashMap::new();
    for domain in domains {
        for (pattern, base, comment) in wildcards {
            if matches_wildcard(domain, base) {
                metrics.record_domain_entry_match(pattern);
                let reason = ExclusionReason {
                    entry: pattern.clone(),
                    comment: comment.clone(),
                };
                matched.insert(domain.clone(), reason);
                break;
            }
        }
    }
    matched
}

/// Appends host-prefix CIDR entries for IPs from wildcard-matched domains.
///
/// For each domain in the wildcard_matched map that resolved successfully,
/// appends a host-prefix `CidrEntry` (`/32` for IPv4, `/128` for IPv6) to
/// the cidr_entries vec with `original_text` set to the wildcard pattern and
/// `comment` from the wildcard match. File-order first-entry-wins means
/// earlier entries in `cidr_entries` already take precedence.
///
/// Returns immediately when the wildcard_matched map is empty.
fn propagate_wildcard_ips(
    results: &[(String, Result<ResolveResult, ResolveError>)],
    wildcard_matched: &HashMap<String, ExclusionReason>,
    cidr_entries: &mut Vec<CidrEntry>,
) {
    if wildcard_matched.is_empty() {
        return;
    }
    for (domain, result) in results {
        if let Some(reason) = wildcard_matched.get(domain) {
            if let Ok(resolve_result) = result {
                for addr in &resolve_result.ipv4_addresses {
                    let ip = IpAddr::V4(*addr);
                    let network = IpNet::new(ip, 32).unwrap();
                    cidr_entries.push(CidrEntry {
                        network,
                        original_text: reason.entry.clone(),
                        comment: reason.comment.clone(),
                    });
                }
                for addr in &resolve_result.ipv6_addresses {
                    let ip = IpAddr::V6(*addr);
                    let network = IpNet::new(ip, 128).unwrap();
                    cidr_entries.push(CidrEntry {
                        network,
                        original_text: reason.entry.clone(),
                        comment: reason.comment.clone(),
                    });
                }
            }
        }
    }
}

/// Builds an IP-to-domains map from the batch resolution results, collapsing
/// duplicate IPs so each unique address maps to all domains that resolved to it.
///
/// Use this after `propagate_wildcard_ips` and before the formatting/printing
/// phase to deduplicate resolved IPs across domains. The returned `IndexMap`
/// preserves first-occurrence order: IPs appear in the order they were first
/// seen when scanning results (IPv4 before IPv6 within each result). Error
/// results are skipped.
fn dedup_resolved_ips(
    results: &[(String, Result<ResolveResult, ResolveError>)],
    metrics: &Arc<Metrics>,
) -> IndexMap<IpAddr, Vec<String>> {
    let mut map: IndexMap<IpAddr, Vec<String>> = IndexMap::new();
    let mut total_ip_occurrences: u64 = 0;
    for (domain, result) in results {
        if let Ok(resolve_result) = result {
            for addr in &resolve_result.ipv4_addresses {
                total_ip_occurrences += 1;
                map.entry(IpAddr::V4(*addr))
                    .or_default()
                    .push(domain.clone());
            }
            for addr in &resolve_result.ipv6_addresses {
                total_ip_occurrences += 1;
                map.entry(IpAddr::V6(*addr))
                    .or_default()
                    .push(domain.clone());
            }
        }
    }
    let unique_ips = map.len() as u64;
    let collapsed = total_ip_occurrences.saturating_sub(unique_ips);
    metrics.record_duplicate_ips_collapsed(collapsed);
    map
}

/// Formats and prints deduplicated IP results, handling warnings and errors
/// from the original results slice.
///
/// Iterates the dedup map in insertion order for IP output lines, and scans
/// the original results for warnings, "no IPs found" cases, and errors.
/// Posts exclusion metrics inline for each IP in the dedup map. Returns the
/// aggregated exit code.
fn format_and_print_deduped(
    deduped: &IndexMap<IpAddr, Vec<String>>,
    results: &[(String, Result<ResolveResult, ResolveError>)],
    exclusions: &exclusion::ExclusionConfig,
    metrics: &Arc<Metrics>,
) -> i32 {
    let mut error_codes: HashSet<i32> = HashSet::new();

    // Handle warnings, empty-IP results, and errors from the original results.
    for (domain, result) in results {
        match result {
            Ok(resolve_result) => {
                for warning in &resolve_result.warnings {
                    tracing::warn!("{warning}");
                }
                if resolve_result.ipv4_addresses.is_empty()
                    && resolve_result.ipv6_addresses.is_empty()
                {
                    tracing::warn!("no IP addresses found for '{domain}'");
                    error_codes.insert(3);
                }
            }
            Err(err) => {
                let (message, exit_code) = error::handle_error(err);
                let is_severe = err.is_transient() || matches!(err, ResolveError::InternalError(_));
                if is_severe {
                    tracing::error!("{message}");
                } else {
                    tracing::warn!("{message}");
                }
                error_codes.insert(exit_code);
            }
        }
    }

    // Print deduplicated IP lines and post exclusion metrics.
    for (&addr, domains) in deduped {
        if let Some(entry) = exclusions.find_cidr_match(addr) {
            metrics.add_excluded_line();
            if !entry.original_text.starts_with("*.") {
                metrics.record_cidr_entry_match(&entry.original_text);
            }
        }
        let line = format_ip_line(addr, domains, exclusions);
        println!("{line}");
    }

    aggregate_exit_codes(&error_codes)
}

/// Resolves a single domain, printing results to stdout and errors to stderr.
/// Returns the exit code for this domain (0 on success, 1–4 on failure).
async fn resolve_single(
    domain: &str,
    exclusions: &exclusion::ExclusionConfig,
    resolver: &Resolver<TokioConnectionProvider>,
    metrics: &Arc<Metrics>,
) -> i32 {
    match resolver::resolve_domain_with_retry(domain, resolver, &resolver::RetryPolicy::default())
        .await
    {
        Ok(result) => {
            metrics.add_resolved_domain();
            for _ in &result.ipv4_addresses {
                metrics.add_resolved_ip();
            }
            for _ in &result.ipv6_addresses {
                metrics.add_resolved_ip();
            }
            for warning in &result.warnings {
                tracing::warn!("{warning}");
            }
            if result.ipv4_addresses.is_empty() && result.ipv6_addresses.is_empty() {
                tracing::warn!("no IP addresses found for '{domain}'");
                3
            } else {
                let output = formatter::format_output(&result, domain, exclusions);
                println!("{output}");
                0
            }
        }
        Err(err) => {
            metrics.add_error(&err);
            let (message, exit_code) = error::handle_error(&err);
            let is_severe = err.is_transient() || matches!(err, ResolveError::InternalError(_));
            if is_severe {
                tracing::error!("{message}");
            } else {
                tracing::warn!("{message}");
            }
            exit_code
        }
    }
}

/// Resolves all domains concurrently, bounded by a semaphore.
///
/// Acquires a permit before spawning each task so that at most
/// `max_concurrent` tasks are live at any time. Returns results
/// in completion order. Does not print any output.
async fn resolve_batch(
    domains: &[String],
    max_concurrent: u32,
    resolver: Arc<Resolver<TokioConnectionProvider>>,
    metrics: &Arc<Metrics>,
) -> Vec<(String, Result<ResolveResult, ResolveError>)> {
    let progress_metrics = Arc::clone(metrics);
    let progress_handle = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let resolved = progress_metrics.resolved_domain_count();
            let total = progress_metrics.total_domain_count();
            let pct = if total == 0 {
                0
            } else {
                (resolved * 100) / total
            };
            tracing::info!("progress: {resolved}/{total} domains resolved ({pct}%)");
        }
    });

    let semaphore = Arc::new(Semaphore::new(max_concurrent as usize));
    let mut join_set = tokio::task::JoinSet::new();

    for domain in domains {
        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .expect("semaphore closed");
        let res = Arc::clone(&resolver);
        let metrics_clone = Arc::clone(metrics);
        let domain_clone = domain.clone();
        join_set.spawn(async move {
            let _permit = permit;
            let result = resolver::resolve_domain_with_retry(
                &domain_clone,
                &res,
                &resolver::RetryPolicy::default(),
            )
            .await;
            match &result {
                Ok(r) => {
                    metrics_clone.add_resolved_domain();
                    for _ in &r.ipv4_addresses {
                        metrics_clone.add_resolved_ip();
                    }
                    for _ in &r.ipv6_addresses {
                        metrics_clone.add_resolved_ip();
                    }
                }
                Err(e) => {
                    metrics_clone.add_error(e);
                }
            }
            (domain_clone, result)
        });
    }

    let mut results = Vec::with_capacity(domains.len());
    while let Some(join_result) = join_set.join_next().await {
        let (domain, result) = join_result.expect("task panicked");
        results.push((domain, result));
    }
    progress_handle.abort();
    results
}

#[tokio::main]
async fn main() {
    let args = cli::parse_args();

    let effective = if args.quiet {
        LogLevel::None
    } else {
        args.log_level
    };
    if effective != LogLevel::None {
        let level = match effective {
            LogLevel::Error => Level::ERROR,
            LogLevel::Warn => Level::WARN,
            LogLevel::Info => Level::INFO,
            LogLevel::Debug => Level::DEBUG,
            LogLevel::Trace => Level::TRACE,
            LogLevel::None => unreachable!(),
        };
        tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
            .with(
                Targets::new()
                    .with_default(Level::ERROR)
                    .with_target("blocklist_dns_resolver", level),
            )
            .init();
    }

    let metrics = Arc::new(Metrics::new());
    metrics.start_timer();

    let resolver = match &args.server {
        Some(addr) => match resolver::parse_dns_server_address(addr) {
            Ok(sock) => {
                let r = resolver::build_resolver_with_server(sock);
                tracing::info!("using custom DNS server: {sock}");
                Arc::new(r)
            }
            Err(err) => {
                let (message, exit_code) = error::handle_error(&err);
                tracing::error!("{message}");
                std::process::exit(exit_code);
            }
        },
        None => match resolver::build_resolver() {
            Ok(r) => Arc::new(r),
            Err(err) => {
                let (message, _) = error::handle_error(&err);
                tracing::error!("{message}");
                std::process::exit(1);
            }
        },
    };

    let mut exclusions = match &args.exclude {
        Some(path) => {
            match exclusion::parse_exclusion_file_async(path, &resolver, &metrics).await {
                Ok(config) => config,
                Err(err) => {
                    tracing::error!("{err}");
                    std::process::exit(1);
                }
            }
        }
        None => exclusion::ExclusionConfig::empty(),
    };

    let exit_code = match args.domain {
        Some(domain) => resolve_single(&domain, &exclusions, &resolver, &metrics).await,
        None => {
            let input = stdin_reader::read_stdin().expect("failed to read stdin");
            let entries = stdin_reader::parse_lines(&input, &metrics);
            let (domains_entries, passthrough): (Vec<_>, Vec<_>) = entries
                .into_iter()
                .partition(|e| matches!(e, InputEntry::Domain(_)));
            let domains: Vec<String> = domains_entries
                .into_iter()
                .filter_map(|e| match e {
                    InputEntry::Domain(s) => Some(s),
                    _ => None,
                })
                .collect();

            // Process passthrough entries against exclusion list
            let has_exclusions = args.exclude.is_some();
            for entry in &passthrough {
                match entry {
                    InputEntry::Ip(addr) => {
                        let exclusion = if has_exclusions {
                            exclusions.find_cidr_match(*addr)
                        } else {
                            None
                        };
                        let line = format_passthrough_entry(&addr.to_string(), exclusion);
                        println!("{line}");
                        metrics.add_passthrough_ip();
                        if exclusion.is_some() {
                            metrics.add_excluded_line();
                        }
                    }
                    InputEntry::Cidr(net) => {
                        let exclusion = if has_exclusions {
                            exclusions.find_cidr_overlap(*net)
                        } else {
                            None
                        };
                        let line = format_passthrough_entry(&net.to_string(), exclusion);
                        println!("{line}");
                        metrics.add_passthrough_cidr();
                        if exclusion.is_some() {
                            metrics.add_excluded_line();
                        }
                    }
                    InputEntry::Domain(_) => unreachable!(),
                }
            }

            tracing::debug!("matching domain names to exclusion list wildcard entries\u{2026}");
            let wildcard_matched =
                build_wildcard_matched_map(&domains, &exclusions.wildcards, &metrics);
            tracing::info!(
                "matched {} domain names to exclusion list wildcard entries",
                wildcard_matched.len()
            );
            metrics.set_total_domains(domains.len() as u64);
            let ip_count = passthrough
                .iter()
                .filter(|e| matches!(e, InputEntry::Ip(_)))
                .count();
            let cidr_count = passthrough
                .iter()
                .filter(|e| matches!(e, InputEntry::Cidr(_)))
                .count();
            let passthrough_count = ip_count + cidr_count;
            if passthrough_count > 0 {
                tracing::info!(
                    "resolving {} domains, {passthrough_count} passthrough entries ({ip_count} IPs, {cidr_count} CIDRs)\u{2026}",
                    domains.len(),
                );
            } else {
                tracing::info!("resolving {} domains\u{2026}", domains.len());
            }
            let results =
                resolve_batch(&domains, args.threads, Arc::clone(&resolver), &metrics).await;
            tracing::debug!("propagating wildcard IPs\u{2026}");
            propagate_wildcard_ips(&results, &wildcard_matched, &mut exclusions.cidr_entries);
            tracing::debug!("deduplicating resolved IPs across domains\u{2026}");
            let deduped = dedup_resolved_ips(&results, &metrics);
            tracing::info!("formatting and printing results\u{2026}");
            format_and_print_deduped(&deduped, &results, &exclusions, &metrics)
        }
    };

    if effective != LogLevel::None {
        let summary = metrics.summarise();
        eprintln!("{summary}");
    }

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    use ipnet::IpNet;
    use proptest::prelude::*;

    use crate::exclusion::CidrEntry;

    /// Verifies that when no domains fail (empty error code set), the aggregate
    /// exit code is 0, indicating complete success. This is the happy-path
    /// baseline — without it, batch mode could incorrectly signal failure when
    /// every domain resolved fine.
    #[test]
    fn test_aggregate_all_success() {
        let codes: HashSet<i32> = HashSet::new();
        assert_eq!(aggregate_exit_codes(&codes), 0);
    }

    /// Verifies that when all failures share the same error type, the aggregate
    /// exit code equals that single type's code. This ensures callers can
    /// distinguish "all failures were network errors" from "mixed failures",
    /// preserving the granularity of the exit-code contract.
    #[test]
    fn test_aggregate_uniform_errors() {
        let mut codes = HashSet::new();
        codes.insert(2);
        assert_eq!(aggregate_exit_codes(&codes), 2);
    }

    /// Verifies that when failures span multiple error types, the aggregate exit
    /// code is 5 (EXIT_MULTIPLE_ERRORS). Without this test, mixed-failure
    /// batches could silently return an arbitrary single error code, misleading
    /// scripts that depend on exit-code semantics.
    #[test]
    fn test_aggregate_mixed_errors() {
        let mut codes = HashSet::new();
        codes.insert(1);
        codes.insert(3);
        assert_eq!(aggregate_exit_codes(&codes), 5);
    }

    /// Generates a valid DNS label (2–10 lowercase alphanumeric chars).
    fn arb_label() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9]{0,8}[a-z0-9]"
    }

    /// Generates a valid domain name with 2–4 labels.
    fn arb_domain() -> impl Strategy<Value = String> {
        proptest::collection::vec(arb_label(), 2..=4).prop_map(|labels| labels.join("."))
    }

    /// Generates a wildcard `(pattern, base, comment)` triple from a valid domain.
    fn arb_wildcard() -> impl Strategy<Value = (String, String, String)> {
        arb_domain().prop_map(|base| (format!("*.{base}"), base, String::new()))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_prepass_wildcard_scanning_correctness(
            domains in proptest::collection::vec(arb_domain(), 0..=15),
            wildcards in proptest::collection::vec(arb_wildcard(), 0..=10),
        ) {
            let result = build_wildcard_matched_map(&domains, &wildcards, &Arc::new(Metrics::new()));

            // (a) Every key is from the input domain list.
            for key in result.keys() {
                prop_assert!(
                    domains.contains(key),
                    "key '{key}' not found in input domains",
                );
            }

            // (b) Every key matches its value's entry via matches_wildcard.
            for (domain, reason) in &result {
                let base = reason.entry.strip_prefix("*.").expect("pattern should start with *.");
                prop_assert!(
                    matches_wildcard(domain, base),
                    "domain '{domain}' does not match pattern '{}'", reason.entry,
                );
            }

            // (c) The value is the first matching pattern in iteration order.
            for (domain, reason) in &result {
                let first_match = wildcards.iter().find(|(_, base, _)| {
                    matches_wildcard(domain, base)
                });
                let expected_pattern = &first_match.unwrap().0;
                prop_assert_eq!(
                    &reason.entry, expected_pattern,
                    "domain '{}' matched '{}' but first match should be '{}'",
                    domain, reason.entry, expected_pattern,
                );
            }

            // (d) No domain that doesn't match any wildcard appears as a key.
            for domain in &domains {
                let matches_any = wildcards.iter().any(|(_, base, _)| {
                    matches_wildcard(domain, base)
                });
                if !matches_any {
                    prop_assert!(
                        !result.contains_key(domain),
                        "domain '{domain}' doesn't match any wildcard but appears in result",
                    );
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_wildcard_match_metrics_recording(
            base_flags in proptest::collection::vec(proptest::bool::ANY, 3..=3),
            domain_indices in proptest::collection::vec(0usize..3, 0..=15),
        ) {
            let bases = ["a.com", "b.com", "c.com"];

            // Build wildcards from bases that are flagged.
            let wildcards: Vec<(String, String, String)> = bases
                .iter()
                .zip(base_flags.iter())
                .filter(|(_, &flag)| flag)
                .map(|(&base, _)| (format!("*.{base}"), base.to_string(), "comment".to_string()))
                .collect();

            // Build input domains as subdomains of the selected bases.
            let domains: Vec<String> = domain_indices
                .iter()
                .map(|&i| format!("sub.{}", bases[i]))
                .collect();

            let metrics = Arc::new(Metrics::new());
            let _result = build_wildcard_matched_map(&domains, &wildcards, &metrics);

            // Compute expected: the set of wildcard patterns that matched at
            // least one input domain.
            let expected: HashSet<String> = wildcards
                .iter()
                .filter(|(_, base, _)| {
                    domains.iter().any(|d| matches_wildcard(d, base))
                })
                .map(|(pattern, _, _)| pattern.clone())
                .collect();

            let actual = metrics.matched_domain_entries_snapshot();
            prop_assert_eq!(
                actual, expected,
                "metrics matched_domain_entries mismatch",
            );
        }
    }

    // Generates a random Vec<i32> of exit codes sampled from {0, 1, 2, 3, 4, 6},
    // collects the non-zero codes into a HashSet, and verifies that
    // `aggregate_exit_codes` returns:
    // - 0 when the non-zero set is empty (all succeeded)
    // - the single code when exactly one distinct non-zero code exists
    // - 5 when two or more distinct non-zero codes exist
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_exit_code_aggregation(
            raw_codes in proptest::collection::vec(
                proptest::sample::select(vec![0, 1, 2, 3, 4, 6]),
                0..=20,
            )
        ) {
            let non_zero: HashSet<i32> = raw_codes
                .iter()
                .copied()
                .filter(|&c| c != 0)
                .collect();

            let result = aggregate_exit_codes(&non_zero);

            match non_zero.len() {
                0 => prop_assert_eq!(result, 0),
                1 => prop_assert_eq!(result, *non_zero.iter().next().unwrap()),
                _ => prop_assert_eq!(result, 5),
            }
        }
    }

    /// Generates a `ResolveResult` with random IPv4/IPv6 addresses.
    fn arb_resolve_result() -> impl Strategy<Value = ResolveResult> {
        (
            proptest::collection::vec(any::<[u8; 4]>(), 0..=4),
            proptest::collection::vec(any::<[u8; 16]>(), 0..=4),
        )
            .prop_map(|(v4_bytes, v6_bytes)| {
                let ipv4_addresses = v4_bytes
                    .into_iter()
                    .map(|b| std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]))
                    .collect();
                let ipv6_addresses = v6_bytes.into_iter().map(std::net::Ipv6Addr::from).collect();
                ResolveResult {
                    ipv4_addresses,
                    ipv6_addresses,
                    cname_chain: Vec::new(),
                    warnings: Vec::new(),
                }
            })
    }

    // Generates random ResolveResults with IPv4/IPv6 addresses, random
    // wildcard_matched maps, and an empty initial cidr_entries. Runs
    // propagate_wildcard_ips and verifies every IP from matched domains
    // appears in cidr_entries with the correct reason.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_postpass_ip_propagation(
            entries in proptest::collection::vec(
                (arb_domain(), arb_resolve_result(), arb_wildcard()),
                1..=10,
            ),
        ) {
            // Reject inputs with duplicate domains to avoid HashMap overwrites
            // that would cause mismatched reason assertions.
            let domains: Vec<&String> = entries.iter().map(|(d, _, _)| d).collect();
            let unique: HashSet<&String> = domains.iter().copied().collect();
            prop_assume!(domains.len() == unique.len());

            // Build results and wildcard_matched from the generated entries.
            let mut results: Vec<(String, Result<ResolveResult, ResolveError>)> = Vec::new();
            let mut wildcard_matched: HashMap<String, ExclusionReason> = HashMap::new();

            for (domain, resolve_result, (pattern, _, comment)) in &entries {
                results.push((domain.clone(), Ok(resolve_result.clone())));
                let reason = ExclusionReason {
                    entry: pattern.clone(),
                    comment: comment.clone(),
                };
                wildcard_matched.insert(domain.clone(), reason);
            }

            let mut cidr_entries: Vec<CidrEntry> = Vec::new();
            propagate_wildcard_ips(&results, &wildcard_matched, &mut cidr_entries);

            // Build a temporary ExclusionConfig for lookup.
            let config = exclusion::ExclusionConfig {
                cidr_entries: cidr_entries.clone(),
                wildcards: Vec::new(),
            };

            // Verify every IP from every matched domain appears in cidr_entries.
            for (domain, resolve_result, _) in &entries {
                for addr in &resolve_result.ipv4_addresses {
                    let ip = IpAddr::V4(*addr);
                    let matched = config.find_cidr_match(ip);
                    prop_assert!(
                        matched.is_some(),
                        "IPv4 {ip} from domain '{domain}' missing from cidr_entries",
                    );
                    // The reason should match one of the wildcard patterns.
                    let entry = matched.unwrap();
                    let first_domain = results.iter().find(|(d, r)| {
                        if let Ok(rr) = r {
                            wildcard_matched.contains_key(d)
                                && rr.ipv4_addresses.contains(addr)
                        } else {
                            false
                        }
                    });
                    if let Some((first_d, _)) = first_domain {
                        let expected = &wildcard_matched[first_d];
                        prop_assert_eq!(
                            &entry.original_text, &expected.entry,
                            "IP {}: expected original_text '{}', got '{}'",
                            ip, expected.entry, entry.original_text,
                        );
                    }
                }
                for addr in &resolve_result.ipv6_addresses {
                    let ip = IpAddr::V6(*addr);
                    let matched = config.find_cidr_match(ip);
                    prop_assert!(
                        matched.is_some(),
                        "IPv6 {ip} from domain '{domain}' missing from cidr_entries",
                    );
                    let entry = matched.unwrap();
                    let first_domain = results.iter().find(|(d, r)| {
                        if let Ok(rr) = r {
                            wildcard_matched.contains_key(d)
                                && rr.ipv6_addresses.contains(addr)
                        } else {
                            false
                        }
                    });
                    if let Some((first_d, _)) = first_domain {
                        let expected = &wildcard_matched[first_d];
                        prop_assert_eq!(
                            &entry.original_text, &expected.entry,
                            "IP {}: expected original_text '{}', got '{}'",
                            ip, expected.entry, entry.original_text,
                        );
                    }
                }
            }
        }
    }

    // Generates cidr_entries with pre-existing entries, then generates results
    // with overlapping IPs. Runs propagate_wildcard_ips and verifies original
    // entries are preserved at their original positions (first-entry-wins
    // means they take precedence at lookup time via find_cidr_match).
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_first_entry_wins_semantics(
            pre_existing in proptest::collection::vec(
                (any::<[u8; 4]>(), arb_label()),
                1..=5,
            ),
            entries in proptest::collection::vec(
                (arb_domain(), arb_wildcard()),
                1..=5,
            ),
        ) {
            // Build pre-existing cidr_entries with known reasons.
            let mut cidr_entries: Vec<CidrEntry> = Vec::new();
            let mut pre_ips: Vec<IpAddr> = Vec::new();
            for (bytes, label) in &pre_existing {
                let ip = IpAddr::V4(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
                cidr_entries.push(CidrEntry {
                    network: IpNet::new(ip, 32).unwrap(),
                    original_text: label.clone(),
                    comment: String::new(),
                });
                pre_ips.push(ip);
            }

            // Snapshot the original entries.
            let original_entries: Vec<CidrEntry> = cidr_entries.clone();

            // Build results where each domain resolves to the pre-existing IPs
            // (guaranteeing overlap).
            let mut results: Vec<(String, Result<ResolveResult, ResolveError>)> = Vec::new();
            let mut wildcard_matched: HashMap<String, ExclusionReason> = HashMap::new();

            for (domain, (pattern, _, comment)) in &entries {
                let ipv4_addresses: Vec<std::net::Ipv4Addr> = pre_ips
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(*v4),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                let resolve_result = ResolveResult {
                    ipv4_addresses,
                    ipv6_addresses: Vec::new(),
                    cname_chain: Vec::new(),
                    warnings: Vec::new(),
                };
                results.push((domain.clone(), Ok(resolve_result)));
                let reason = ExclusionReason {
                    entry: pattern.clone(),
                    comment: comment.clone(),
                };
                wildcard_matched.insert(domain.clone(), reason);
            }

            propagate_wildcard_ips(&results, &wildcard_matched, &mut cidr_entries);

            // Verify original entries are still at their original positions.
            for (i, original) in original_entries.iter().enumerate() {
                prop_assert_eq!(
                    &cidr_entries[i],
                    original,
                    "pre-existing entry at index {} was modified", i,
                );
            }

            // Verify find_cidr_match returns the original (first) entry for each pre-existing IP.
            let config = exclusion::ExclusionConfig {
                cidr_entries: cidr_entries.clone(),
                wildcards: Vec::new(),
            };
            for (i, ip) in pre_ips.iter().enumerate() {
                let matched = config.find_cidr_match(*ip);
                prop_assert!(
                    matched.is_some(),
                    "pre-existing IP {ip} not found via find_cidr_match",
                );
                prop_assert_eq!(
                    &matched.unwrap().original_text,
                    &original_entries[i].original_text,
                    "pre-existing IP {}: find_cidr_match returned wrong entry", ip,
                );
            }
        }
    }

    // Generates a shared IPv4 address, a wildcard-matched domain and a
    // non-matched domain both resolving to it. Runs propagate_wildcard_ips
    // to insert the shared IP into the exclusion map, then calls
    // format_output for the non-matched domain and verifies the output
    // contains an exclusion line with the wildcard pattern as reason.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_shared_ip_exclusion_across_domains(
            shared_bytes in any::<[u8; 4]>(),
            wildcard_base in arb_domain(),
            sub_label in arb_label(),
            non_matched_domain in arb_domain(),
        ) {
            let shared_ip = std::net::Ipv4Addr::new(
                shared_bytes[0], shared_bytes[1], shared_bytes[2], shared_bytes[3],
            );
            let pattern = format!("*.{wildcard_base}");
            let matched_domain = format!("{sub_label}.{wildcard_base}");

            // Both domains resolve to the same shared IP.
            let resolve_result = ResolveResult {
                ipv4_addresses: vec![shared_ip],
                ipv6_addresses: Vec::new(),
                cname_chain: Vec::new(),
                warnings: Vec::new(),
            };

            let results: Vec<(String, Result<ResolveResult, ResolveError>)> = vec![
                (matched_domain.clone(), Ok(resolve_result.clone())),
                (non_matched_domain.clone(), Ok(resolve_result.clone())),
            ];

            // Only the wildcard-matched domain is in the map.
            let mut wildcard_matched: HashMap<String, ExclusionReason> = HashMap::new();
            let reason = ExclusionReason {
                entry: pattern.clone(),
                comment: String::new(),
            };
            wildcard_matched.insert(matched_domain, reason);

            // Start with an empty exclusion config.
            let mut exclusions = exclusion::ExclusionConfig::empty();
            exclusions.wildcards.push((
                pattern.clone(),
                wildcard_base.clone(),
                String::new(),
            ));

            // Post-pass: propagate IPs from the wildcard-matched domain.
            propagate_wildcard_ips(&results, &wildcard_matched, &mut exclusions.cidr_entries);

            // Format output for the non-matched domain.
            let output = formatter::format_output(
                &resolve_result,
                &non_matched_domain,
                &exclusions,
            );

            // The output must contain an exclusion line for the shared IP
            // with the wildcard pattern as the reason and the input domain.
            let expected_exclusion = format!("# {shared_ip} - excluded: {pattern} ({non_matched_domain})");
            prop_assert!(
                output.contains(&expected_exclusion),
                "expected exclusion line '{}' in output for non-matched domain '{}', got: '{}'",
                expected_exclusion, non_matched_domain, output,
            );
        }
    }

    // Generates random domain lists with empty wildcards and verifies
    // `build_wildcard_matched_map` returns an empty map. Then generates
    // random `cidr_entries` and runs `propagate_wildcard_ips` with an empty
    // `wildcard_matched` map, verifying `cidr_entries` is completely unchanged.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_empty_wildcards_noop(
            domains in proptest::collection::vec(arb_domain(), 0..=15),
            pre_existing in proptest::collection::vec(
                (any::<[u8; 4]>(), arb_label()),
                0..=10,
            ),
            entries in proptest::collection::vec(
                (arb_domain(), arb_resolve_result()),
                0..=10,
            ),
        ) {
            // (a) build_wildcard_matched_map with empty wildcards returns empty.
            let empty_wildcards: Vec<(String, String, String)> = Vec::new();
            let matched = build_wildcard_matched_map(&domains, &empty_wildcards, &Arc::new(Metrics::new()));
            prop_assert!(
                matched.is_empty(),
                "expected empty map from build_wildcard_matched_map with no wildcards, got {} entries",
                matched.len(),
            );

            // (b) propagate_wildcard_ips with empty wildcard_matched leaves cidr_entries unchanged.
            let mut cidr_entries: Vec<CidrEntry> = Vec::new();
            for (bytes, label) in &pre_existing {
                let ip = IpAddr::V4(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
                cidr_entries.push(CidrEntry {
                    network: IpNet::new(ip, 32).unwrap(),
                    original_text: label.clone(),
                    comment: String::new(),
                });
            }
            let snapshot: Vec<CidrEntry> = cidr_entries.clone();

            let empty_matched: HashMap<String, ExclusionReason> = HashMap::new();
            let results: Vec<(String, Result<ResolveResult, ResolveError>)> = entries
                .into_iter()
                .map(|(domain, rr)| (domain, Ok(rr)))
                .collect();

            propagate_wildcard_ips(&results, &empty_matched, &mut cidr_entries);

            prop_assert_eq!(
                cidr_entries, snapshot,
                "cidr_entries was modified by propagate_wildcard_ips with empty wildcard_matched",
            );
        }
    }

    /// Domain matching a single wildcard produces the correct mapping.
    #[test]
    fn test_build_wildcard_single_match() {
        let domains = vec!["sub.example.com".to_string()];
        let wildcards = vec![(
            "*.example.com".to_string(),
            "example.com".to_string(),
            String::new(),
        )];
        let result = build_wildcard_matched_map(&domains, &wildcards, &Arc::new(Metrics::new()));
        assert_eq!(result.len(), 1);
        assert_eq!(
            result["sub.example.com"],
            ExclusionReason {
                entry: "*.example.com".into(),
                comment: String::new()
            },
        );
    }

    /// Domain matching multiple wildcards uses the first matching pattern.
    #[test]
    fn test_build_wildcard_first_wins() {
        let domains = vec!["a.b.example.com".to_string()];
        let wildcards = vec![
            (
                "*.b.example.com".to_string(),
                "b.example.com".to_string(),
                String::new(),
            ),
            (
                "*.example.com".to_string(),
                "example.com".to_string(),
                String::new(),
            ),
        ];
        let result = build_wildcard_matched_map(&domains, &wildcards, &Arc::new(Metrics::new()));
        assert_eq!(result.len(), 1);
        assert_eq!(
            result["a.b.example.com"],
            ExclusionReason {
                entry: "*.b.example.com".into(),
                comment: String::new()
            },
        );
    }

    /// Domain matching no wildcards produces an empty map entry for that domain.
    #[test]
    fn test_build_wildcard_no_match() {
        let domains = vec!["other.org".to_string()];
        let wildcards = vec![(
            "*.example.com".to_string(),
            "example.com".to_string(),
            String::new(),
        )];
        let result = build_wildcard_matched_map(&domains, &wildcards, &Arc::new(Metrics::new()));
        assert!(result.is_empty());
    }

    /// Empty domain list produces an empty map.
    #[test]
    fn test_build_wildcard_empty_domains() {
        let domains: Vec<String> = Vec::new();
        let wildcards = vec![(
            "*.example.com".to_string(),
            "example.com".to_string(),
            String::new(),
        )];
        let result = build_wildcard_matched_map(&domains, &wildcards, &Arc::new(Metrics::new()));
        assert!(result.is_empty());
    }

    /// Empty wildcards list produces an empty map without iterating domains.
    #[test]
    fn test_build_wildcard_empty_wildcards() {
        let domains = vec!["sub.example.com".to_string(), "other.org".to_string()];
        let wildcards: Vec<(String, String, String)> = Vec::new();
        let result = build_wildcard_matched_map(&domains, &wildcards, &Arc::new(Metrics::new()));
        assert!(result.is_empty());
    }

    /// Single matched domain with IPs inserts all addresses into cidr_entries.
    #[test]
    fn test_propagate_single_matched_domain() {
        let resolve_result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: vec!["::1".parse().unwrap()],
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> =
            vec![("sub.blocked.com".to_string(), Ok(resolve_result))];
        let mut wildcard_matched = HashMap::new();
        let reason = ExclusionReason {
            entry: "*.blocked.com".into(),
            comment: String::new(),
        };
        wildcard_matched.insert("sub.blocked.com".to_string(), reason);
        let mut cidr_entries: Vec<CidrEntry> = Vec::new();

        propagate_wildcard_ips(&results, &wildcard_matched, &mut cidr_entries);

        assert_eq!(cidr_entries.len(), 2);
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "::1".parse().unwrap();
        let v4_match = cidr_entries.iter().find(|e| e.network.contains(&v4));
        assert!(v4_match.is_some());
        assert_eq!(v4_match.unwrap().original_text, "*.blocked.com");
        let v6_match = cidr_entries.iter().find(|e| e.network.contains(&v6));
        assert!(v6_match.is_some());
        assert_eq!(v6_match.unwrap().original_text, "*.blocked.com");
    }

    /// Multiple matched domains insert all their IPs.
    #[test]
    fn test_propagate_multiple_matched_domains() {
        let r1 = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let r2 = ResolveResult {
            ipv4_addresses: vec!["192.0.2.2".parse().unwrap()],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> = vec![
            ("a.blocked.com".to_string(), Ok(r1)),
            ("b.other.com".to_string(), Ok(r2)),
        ];
        let mut wildcard_matched = HashMap::new();
        wildcard_matched.insert(
            "a.blocked.com".to_string(),
            ExclusionReason {
                entry: "*.blocked.com".into(),
                comment: String::new(),
            },
        );
        wildcard_matched.insert(
            "b.other.com".to_string(),
            ExclusionReason {
                entry: "*.other.com".into(),
                comment: String::new(),
            },
        );
        let mut cidr_entries: Vec<CidrEntry> = Vec::new();

        propagate_wildcard_ips(&results, &wildcard_matched, &mut cidr_entries);

        assert_eq!(cidr_entries.len(), 2);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        let m1 = cidr_entries.iter().find(|e| e.network.contains(&ip1));
        assert!(m1.is_some());
        assert_eq!(m1.unwrap().original_text, "*.blocked.com");
        let m2 = cidr_entries.iter().find(|e| e.network.contains(&ip2));
        assert!(m2.is_some());
        assert_eq!(m2.unwrap().original_text, "*.other.com");
    }

    /// Matched domain with resolution error is skipped (no panic, no insertion).
    #[test]
    fn test_propagate_skips_resolution_errors() {
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> = vec![(
            "sub.blocked.com".to_string(),
            Err(ResolveError::network_error("sub.blocked.com", "timeout")),
        )];
        let mut wildcard_matched = HashMap::new();
        let reason = ExclusionReason {
            entry: "*.blocked.com".into(),
            comment: String::new(),
        };
        wildcard_matched.insert("sub.blocked.com".to_string(), reason);
        let mut cidr_entries: Vec<CidrEntry> = Vec::new();

        propagate_wildcard_ips(&results, &wildcard_matched, &mut cidr_entries);

        assert!(cidr_entries.is_empty());
    }

    /// First-entry-wins: pre-existing cidr_entries entry is not overwritten.
    #[test]
    fn test_propagate_first_entry_wins() {
        let resolve_result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> =
            vec![("sub.blocked.com".to_string(), Ok(resolve_result))];
        let mut wildcard_matched = HashMap::new();
        let reason = ExclusionReason {
            entry: "*.blocked.com".into(),
            comment: String::new(),
        };
        wildcard_matched.insert("sub.blocked.com".to_string(), reason);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let mut cidr_entries: Vec<CidrEntry> = vec![CidrEntry {
            network: IpNet::new(ip, 32).unwrap(),
            original_text: "original-reason".into(),
            comment: String::new(),
        }];

        propagate_wildcard_ips(&results, &wildcard_matched, &mut cidr_entries);

        // The original entry is still first, so find_cidr_match returns it.
        let config = exclusion::ExclusionConfig {
            cidr_entries,
            wildcards: Vec::new(),
        };
        let matched = config.find_cidr_match(ip);
        assert!(matched.is_some());
        assert_eq!(matched.unwrap().original_text, "original-reason");
    }

    /// Two domains resolve to the same IP; one matches a wildcard. After
    /// propagation, the non-matched domain's formatted output shows the
    /// shared IP as excluded with the wildcard pattern as reason.
    #[test]
    fn test_shared_ip_scenario_motivating_bug() {
        let shared_ip: std::net::Ipv4Addr = "192.0.2.1".parse().unwrap();
        let resolve_result = ResolveResult {
            ipv4_addresses: vec![shared_ip],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };

        // sub.blocked.com matches *.blocked.com; other.com does not.
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> = vec![
            ("sub.blocked.com".to_string(), Ok(resolve_result.clone())),
            ("other.com".to_string(), Ok(resolve_result.clone())),
        ];

        let mut wildcard_matched = HashMap::new();
        let reason = ExclusionReason {
            entry: "*.blocked.com".into(),
            comment: String::new(),
        };
        wildcard_matched.insert("sub.blocked.com".to_string(), reason);

        let mut exclusions = exclusion::ExclusionConfig::empty();
        exclusions.wildcards.push((
            "*.blocked.com".to_string(),
            "blocked.com".to_string(),
            String::new(),
        ));

        // Post-pass: propagate the shared IP from the matched domain.
        propagate_wildcard_ips(&results, &wildcard_matched, &mut exclusions.cidr_entries);

        // Format output for the non-matched domain.
        let output = formatter::format_output(&resolve_result, "other.com", &exclusions);

        assert_eq!(
            output, "# 192.0.2.1 - excluded: *.blocked.com (other.com)",
            "non-matched domain 'other.com' should show shared IP as excluded",
        );
    }

    // Generates random batch results with controlled IP overlap and verifies
    // that the dedup map's key set equals the set of all IPs from Ok results,
    // and that each key's domain list contains exactly the domains whose
    // ResolveResult included that IP.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_dedup_map_correctness(
            entries in proptest::collection::vec(
                (arb_domain(), arb_resolve_result()),
                0..=10,
            ),
            error_domains in proptest::collection::vec(arb_domain(), 0..=3),
        ) {
            let mut results: Vec<(String, Result<ResolveResult, ResolveError>)> = entries
                .iter()
                .map(|(d, rr)| (d.clone(), Ok(rr.clone())))
                .collect();
            for d in &error_domains {
                results.push((d.clone(), Err(ResolveError::network_error(d, "timeout"))));
            }

            let metrics = Arc::new(Metrics::new());
            let map = dedup_resolved_ips(&results, &metrics);

            // Collect the expected set of unique IPs from Ok results.
            let mut expected_ips: HashSet<IpAddr> = HashSet::new();
            for (_, result) in &results {
                if let Ok(rr) = result {
                    for addr in &rr.ipv4_addresses {
                        expected_ips.insert(IpAddr::V4(*addr));
                    }
                    for addr in &rr.ipv6_addresses {
                        expected_ips.insert(IpAddr::V6(*addr));
                    }
                }
            }

            // (a) Key set matches expected unique IPs.
            let map_keys: HashSet<IpAddr> = map.keys().copied().collect();
            prop_assert_eq!(
                map_keys, expected_ips,
                "dedup map key set does not match expected unique IPs",
            );

            // (b) Per-key domain lists contain exactly the right domains.
            for (&ip, domains) in &map {
                let expected_domains: Vec<String> = results
                    .iter()
                    .filter_map(|(d, r)| {
                        if let Ok(rr) = r {
                            let has_ip = rr.ipv4_addresses.iter().any(|a| IpAddr::V4(*a) == ip)
                                || rr.ipv6_addresses.iter().any(|a| IpAddr::V6(*a) == ip);
                            if has_ip { Some(d.clone()) } else { None }
                        } else {
                            None
                        }
                    })
                    .collect();
                prop_assert_eq!(
                    domains, &expected_domains,
                    "domain list mismatch for IP {}",
                    ip,
                );
            }
        }
    }

    // Generates random batch results, independently counts total IP
    // occurrences and unique IPs, and verifies the duplicate_ips_collapsed
    // metric equals the difference.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn prop_duplicate_ips_collapsed_counter(
            entries in proptest::collection::vec(
                (arb_domain(), arb_resolve_result()),
                0..=10,
            ),
            error_domains in proptest::collection::vec(arb_domain(), 0..=3),
        ) {
            let mut results: Vec<(String, Result<ResolveResult, ResolveError>)> = entries
                .iter()
                .map(|(d, rr)| (d.clone(), Ok(rr.clone())))
                .collect();
            for d in &error_domains {
                results.push((d.clone(), Err(ResolveError::network_error(d, "timeout"))));
            }

            let metrics = Arc::new(Metrics::new());
            let _map = dedup_resolved_ips(&results, &metrics);

            // Independently compute expected counter.
            let mut total: u64 = 0;
            let mut unique: HashSet<IpAddr> = HashSet::new();
            for (_, result) in &results {
                if let Ok(rr) = result {
                    for addr in &rr.ipv4_addresses {
                        total += 1;
                        unique.insert(IpAddr::V4(*addr));
                    }
                    for addr in &rr.ipv6_addresses {
                        total += 1;
                        unique.insert(IpAddr::V6(*addr));
                    }
                }
            }
            let expected = total - unique.len() as u64;

            prop_assert_eq!(
                metrics.duplicate_ips_collapsed(), expected,
                "duplicate_ips_collapsed metric mismatch",
            );
        }
    }

    /// Empty results produce an empty dedup map and a zero collapsed counter.
    #[test]
    fn test_dedup_empty_results() {
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> = Vec::new();
        let metrics = Arc::new(Metrics::new());
        let map = dedup_resolved_ips(&results, &metrics);
        assert!(map.is_empty());
        assert_eq!(metrics.duplicate_ips_collapsed(), 0);
    }

    /// All-error results produce an empty dedup map and a zero collapsed counter.
    #[test]
    fn test_dedup_all_errors() {
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> = vec![
            (
                "a.com".to_string(),
                Err(ResolveError::network_error("a.com", "timeout")),
            ),
            (
                "b.com".to_string(),
                Err(ResolveError::dns_server_error("b.com", "NXDOMAIN")),
            ),
        ];
        let metrics = Arc::new(Metrics::new());
        let map = dedup_resolved_ips(&results, &metrics);
        assert!(map.is_empty());
        assert_eq!(metrics.duplicate_ips_collapsed(), 0);
    }

    /// No duplicate IPs: each domain resolves to a distinct IP, counter is 0.
    #[test]
    fn test_dedup_no_duplicates() {
        let r1 = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let r2 = ResolveResult {
            ipv4_addresses: vec!["192.0.2.2".parse().unwrap()],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> =
            vec![("a.com".to_string(), Ok(r1)), ("b.com".to_string(), Ok(r2))];
        let metrics = Arc::new(Metrics::new());
        let map = dedup_resolved_ips(&results, &metrics);
        assert_eq!(map.len(), 2);
        assert_eq!(metrics.duplicate_ips_collapsed(), 0);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        assert_eq!(map[&ip1], vec!["a.com"]);
        assert_eq!(map[&ip2], vec!["b.com"]);
    }

    /// Multiple domains share the same IP: collapsed counter reflects the overlap.
    #[test]
    fn test_dedup_all_duplicates() {
        let shared_ip: std::net::Ipv4Addr = "10.0.0.1".parse().unwrap();
        let r1 = ResolveResult {
            ipv4_addresses: vec![shared_ip],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let r2 = ResolveResult {
            ipv4_addresses: vec![shared_ip],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let r3 = ResolveResult {
            ipv4_addresses: vec![shared_ip],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> = vec![
            ("a.com".to_string(), Ok(r1)),
            ("b.com".to_string(), Ok(r2)),
            ("c.com".to_string(), Ok(r3)),
        ];
        let metrics = Arc::new(Metrics::new());
        let map = dedup_resolved_ips(&results, &metrics);
        assert_eq!(map.len(), 1);
        // 3 total occurrences - 1 unique = 2 collapsed
        assert_eq!(metrics.duplicate_ips_collapsed(), 2);
        let ip: IpAddr = IpAddr::V4(shared_ip);
        assert_eq!(map[&ip], vec!["a.com", "b.com", "c.com"]);
    }

    /// Mixed success and network error: the error produces exit code 2.
    #[test]
    fn test_deduped_print_mixed_results_exit_code() {
        let ok_result = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> = vec![
            ("good.com".to_string(), Ok(ok_result)),
            (
                "bad.com".to_string(),
                Err(ResolveError::network_error("bad.com", "timeout")),
            ),
        ];
        let metrics = Arc::new(Metrics::new());
        let deduped = dedup_resolved_ips(&results, &metrics);
        let exclusions = exclusion::ExclusionConfig::empty();
        let exit_code = format_and_print_deduped(&deduped, &results, &exclusions, &metrics);
        assert_eq!(exit_code, 2);
    }

    /// All results succeed: exit code is 0.
    #[test]
    fn test_deduped_print_all_success_exit_code() {
        let r1 = ResolveResult {
            ipv4_addresses: vec!["192.0.2.1".parse().unwrap()],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let r2 = ResolveResult {
            ipv4_addresses: vec!["192.0.2.2".parse().unwrap()],
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> =
            vec![("a.com".to_string(), Ok(r1)), ("b.com".to_string(), Ok(r2))];
        let metrics = Arc::new(Metrics::new());
        let deduped = dedup_resolved_ips(&results, &metrics);
        let exclusions = exclusion::ExclusionConfig::empty();
        let exit_code = format_and_print_deduped(&deduped, &results, &exclusions, &metrics);
        assert_eq!(exit_code, 0);
    }

    /// Two different error types: aggregated exit code is 5 (multiple errors).
    #[test]
    fn test_deduped_print_multiple_error_types_exit_code() {
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> = vec![
            (
                "bad1.com".to_string(),
                Err(ResolveError::network_error("bad1.com", "timeout")),
            ),
            (
                "bad2.com".to_string(),
                Err(ResolveError::dns_server_error("bad2.com", "NXDOMAIN")),
            ),
        ];
        let metrics = Arc::new(Metrics::new());
        let deduped = dedup_resolved_ips(&results, &metrics);
        let exclusions = exclusion::ExclusionConfig::empty();
        let exit_code = format_and_print_deduped(&deduped, &results, &exclusions, &metrics);
        assert_eq!(exit_code, 5);
    }

    /// Successful result with no IPs: exit code is 3 (no addresses found).
    #[test]
    fn test_deduped_print_empty_ips_exit_code() {
        let empty_result = ResolveResult {
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
            cname_chain: Vec::new(),
            warnings: Vec::new(),
        };
        let results: Vec<(String, Result<ResolveResult, ResolveError>)> =
            vec![("empty.com".to_string(), Ok(empty_result))];
        let metrics = Arc::new(Metrics::new());
        let deduped = dedup_resolved_ips(&results, &metrics);
        let exclusions = exclusion::ExclusionConfig::empty();
        let exit_code = format_and_print_deduped(&deduped, &results, &exclusions, &metrics);
        assert_eq!(exit_code, 3);
    }
}
