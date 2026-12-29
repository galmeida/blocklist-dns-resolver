mod blocklist;
mod cli;
mod error;
mod exclusion;
mod metrics;
mod records;
mod resolver;
mod stdin_reader;

use std::collections::HashSet;
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use tokio::task::JoinSet;
use tracing::Level;
use tracing_subscriber::{filter::Targets, prelude::*};

use crate::blocklist::{Row, LISTED_DIRECTLY};
use crate::cli::LogLevel;
use crate::error::ResolveError;
use crate::exclusion::ExclusionConfig;
use crate::metrics::Metrics;
use crate::stdin_reader::Input;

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

/// A name to resolve, and what its addresses are for. At least one of `listed`
/// and `excluded` is set.
struct Lookup<'a> {
    name: &'a str,
    /// Position of the name in the input, if its addresses are to be blocked.
    listed: Option<u32>,
    /// Position of the exclusion entry that applies to its addresses.
    excluded: Option<u32>,
    /// Whether the exclusion file names it, so that a failure stops the run.
    required: bool,
}

/// Lists the names to resolve, each one once, even if it is in both the input
/// and the exclusion file.
///
/// Input names that match an exclusion are still resolved: their addresses must
/// also be kept out of the blocklist when they come from another entry. Names
/// from the exclusion file come first, so that a failure stops the run early.
/// `names` must be sorted.
fn plan_lookups<'a>(
    names: &'a [String],
    exclusions: &'a ExclusionConfig,
) -> impl Iterator<Item = Lookup<'a>> {
    let required = exclusions.names.iter().map(|(name, &id)| Lookup {
        name,
        listed: names.binary_search(name).ok().map(|i| i as u32),
        excluded: Some(id),
        required: true,
    });
    let others = names
        .iter()
        .enumerate()
        .filter(|(_, name)| !exclusions.names.contains_key(*name))
        .map(|(i, name)| Lookup {
            name,
            listed: Some(i as u32),
            excluded: exclusions.match_name(name),
            required: false,
        });
    required.chain(others)
}

/// Prints an error to the log and returns its exit code.
fn log_error(err: &ResolveError) -> i32 {
    let (message, exit_code) = error::handle_error(err);
    if err.is_transient() || matches!(err, ResolveError::InternalError(_)) {
        tracing::error!("{message}");
    } else {
        tracing::warn!("{message}");
    }
    exit_code
}

/// Logs the progress every 5 seconds, until the task is aborted.
async fn log_progress(metrics: Arc<Metrics>) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let resolved = metrics.resolved_domain_count();
        let total = metrics.total_domain_count();
        let pct = (resolved * 100).checked_div(total).unwrap_or(0);
        tracing::info!("progress: {resolved}/{total} domains resolved ({pct}%)");
    }
}

/// Resolves names concurrently, at most `max_concurrent` at a time, and adds
/// their addresses to `blocked` and `excluded`.
///
/// Returns the exit codes of the names that failed, or a message if a name from
/// the exclusion file failed, even in part: without all its addresses, the
/// blocklist could block what the user wants to protect.
async fn resolve_names(
    mut lookups: impl Iterator<Item = Lookup<'_>>,
    max_concurrent: usize,
    resolver: &Arc<TokioResolver>,
    blocked: &mut Vec<Row>,
    excluded: &mut Vec<Row>,
    metrics: &Metrics,
) -> Result<HashSet<i32>, String> {
    let mut error_codes = HashSet::new();
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < max_concurrent {
            let Some(lookup) = lookups.next() else { break };
            let Lookup {
                listed,
                excluded,
                required,
                ..
            } = lookup;
            let name = lookup.name.to_owned();
            let resolver = Arc::clone(resolver);
            tasks.spawn(async move {
                let policy = resolver::RetryPolicy::default();
                let result = resolver::resolve_domain_with_retry(&name, &resolver, &policy).await;
                (name, listed, excluded, required, result)
            });
        }
        let Some(finished) = tasks.join_next().await else {
            return Ok(error_codes);
        };
        let (name, listed_id, excluded_id, required, result) = finished.expect("task panicked");

        let result = match result {
            Ok(result) => result,
            Err(err) if required => {
                metrics.add_exclusion_error(&err);
                return Err(format!(
                    "failed to resolve exclusion domain '{name}' — {err}"
                ));
            }
            Err(err) => {
                metrics.add_error(&err);
                error_codes.insert(log_error(&err));
                continue;
            }
        };
        for failed in &result.failed_lookups {
            if required {
                metrics.add_exclusion_error(&failed.error);
                return Err(format!(
                    "failed to resolve exclusion domain '{name}' — {failed}"
                ));
            }
            tracing::warn!("incomplete result for '{name}': {failed}");
        }
        for warning in &result.warnings {
            tracing::warn!("{warning}");
        }
        if listed_id.is_some() {
            metrics.add_resolved_domain();
        }
        if result.ipv4_addresses.is_empty() && result.ipv6_addresses.is_empty() {
            tracing::warn!("no IP addresses found for '{name}'");
            if listed_id.is_some() {
                error_codes.insert(3);
            }
        }

        let ipv4 = result.ipv4_addresses.into_iter().map(IpAddr::V4);
        let ipv6 = result.ipv6_addresses.into_iter().map(IpAddr::V6);
        for ip in ipv4.chain(ipv6) {
            if let Some(id) = listed_id {
                metrics.add_resolved_ip();
                blocked.push(Row::from_ip(ip, id));
            }
            if let Some(id) = excluded_id {
                excluded.push(Row::from_ip(ip, id));
            }
        }
    }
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
        Some(addr) => match resolver::parse_dns_server_address(addr).and_then(|sock| {
            tracing::info!("using custom DNS server: {sock}");
            resolver::build_resolver_with_server(sock)
        }) {
            Ok(r) => Arc::new(r),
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
        Some(path) => exclusion::load_exclusion_file(path).unwrap_or_else(|err| {
            tracing::error!("{err}");
            std::process::exit(1);
        }),
        None => ExclusionConfig::default(),
    };

    let input = match &args.domain {
        Some(domain) => Input::from_domain(domain),
        None => stdin_reader::parse_lines(std::io::stdin().lock(), &metrics)
            .expect("failed to read stdin"),
    };
    let names = input.names;
    metrics.set_total_domains(names.len() as u64);
    tracing::info!(
        "resolving {} domains, {} IPs and networks listed directly\u{2026}",
        names.len(),
        input.networks.len(),
    );

    let mut blocked: Vec<Row> = input
        .networks
        .into_iter()
        .map(|net| Row {
            net,
            source: LISTED_DIRECTLY,
        })
        .collect();
    let mut excluded = std::mem::take(&mut exclusions.networks);

    let progress = tokio::spawn(log_progress(Arc::clone(&metrics)));
    let error_codes = resolve_names(
        plan_lookups(&names, &exclusions),
        args.threads as usize,
        &resolver,
        &mut blocked,
        &mut excluded,
        &metrics,
    )
    .await
    .unwrap_or_else(|err| {
        tracing::error!("{err}");
        std::process::exit(1);
    });
    progress.abort();

    tracing::info!("printing results\u{2026}");
    let mut out = BufWriter::new(std::io::stdout().lock());
    blocklist::write_blocklist(
        &mut out,
        blocked,
        &names,
        excluded,
        &exclusions.reasons,
        &metrics,
    )
    .and_then(|()| out.flush())
    .expect("failed to write to stdout");
    let exit_code = aggregate_exit_codes(&error_codes);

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
    use proptest::prelude::*;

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
}
