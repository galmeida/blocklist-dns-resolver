mod blocklist;
mod cache;
mod cli;
mod error;
mod exclusion;
mod metrics;
mod resolver;
mod stdin_reader;

use std::collections::HashSet;
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_resolver::TokioResolver;
use tokio::task::JoinSet;
use tracing::Level;
use tracing_subscriber::{filter::Targets, prelude::*};

use crate::blocklist::{Row, LISTED_DIRECTLY};
use crate::cache::AddressCache;
use crate::cli::{Cli, LogLevel};
use crate::error::ResolveError;
use crate::exclusion::ExclusionConfig;
use crate::metrics::Metrics;
use crate::resolver::QueryLimits;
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

/// How to find the addresses of the names of one list.
struct ListSettings {
    limits: QueryLimits,
    /// How long remembered addresses count, in seconds. 0 turns the cache off.
    cache_ttl: u64,
}

struct Settings {
    max_concurrent: usize,
    /// For names in the exclusion file or that match one of its wildcards.
    exclude: ListSettings,
    /// For all other names.
    input: ListSettings,
}

impl Settings {
    fn from_args(args: &Cli) -> Self {
        let list = |confirm, max, ttl_minutes| ListSettings {
            limits: QueryLimits { confirm, max },
            cache_ttl: u64::from(ttl_minutes) * 60,
        };
        Self {
            max_concurrent: args.threads as usize,
            exclude: list(
                args.exclude_confirm_queries,
                args.exclude_max_queries,
                args.exclude_cache_ttl,
            ),
            input: list(
                args.input_confirm_queries,
                args.input_max_queries,
                args.input_cache_ttl,
            ),
        }
    }

    fn of_list(&self, is_excluded: bool) -> &ListSettings {
        if is_excluded {
            &self.exclude
        } else {
            &self.input
        }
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

/// Reads the cache file. If that fails, logs the error and returns `None`, so
/// that the run continues without a cache and leaves the file alone.
fn load_cache(path: &Path) -> Option<(&Path, AddressCache)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    match AddressCache::load(path, now) {
        Ok(cache) => Some((path, cache)),
        Err(err) => {
            tracing::error!("cannot read cache file '{}': {err}", path.display());
            None
        }
    }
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

/// Resolves names concurrently, and adds their addresses, including the ones
/// remembered in the cache, to `blocked` and `excluded`.
///
/// Returns the exit codes of the names that failed, or a message if a name from
/// the exclusion file failed, even in part: without all its addresses, the
/// blocklist could block what the user wants to protect.
async fn resolve_names(
    mut lookups: impl Iterator<Item = Lookup<'_>>,
    settings: &Settings,
    resolver: &Arc<TokioResolver>,
    mut cache: Option<&mut AddressCache>,
    blocked: &mut Vec<Row>,
    excluded: &mut Vec<Row>,
    metrics: &Metrics,
) -> Result<HashSet<i32>, String> {
    let mut error_codes = HashSet::new();
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < settings.max_concurrent {
            let Some(lookup) = lookups.next() else { break };
            let Lookup {
                listed,
                excluded,
                required,
                ..
            } = lookup;
            let limits = settings.of_list(excluded.is_some()).limits;
            let name = lookup.name.to_owned();
            let resolver = Arc::clone(resolver);
            tasks.spawn(async move {
                let policy = resolver::RetryPolicy::default();
                let mut result =
                    resolver::resolve_domain_with_retry(&name, &resolver, &policy).await;
                let mut stats = None;
                if let Ok(result) = &mut result {
                    if limits.confirm > 0 && result.failed_lookups.is_empty() {
                        let query = || resolver::resolve_domain(&name, &resolver);
                        stats = Some(resolver::confirm_addresses(result, limits, query).await);
                    }
                }
                (name, listed, excluded, required, result, stats)
            });
        }
        let Some(finished) = tasks.join_next().await else {
            return Ok(error_codes);
        };
        let (name, listed_id, excluded_id, required, result, stats) =
            finished.expect("task panicked");

        let mut found: Vec<IpAddr> = Vec::new();
        match result {
            Ok(result) => {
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
                found.extend(result.ipv4_addresses.into_iter().map(IpAddr::V4));
                found.extend(result.ipv6_addresses.into_iter().map(IpAddr::V6));
            }
            Err(err) if required => {
                metrics.add_exclusion_error(&err);
                return Err(format!(
                    "failed to resolve exclusion domain '{name}' — {err}"
                ));
            }
            Err(err) => {
                metrics.add_error(&err);
                error_codes.insert(log_error(&err));
            }
        }
        if listed_id.is_some() {
            for _ in &found {
                metrics.add_resolved_ip();
            }
        }

        let is_excluded = excluded_id.is_some();
        let cache_ttl = settings.of_list(is_excluded).cache_ttl;
        let mut remembered = cache::Remembered::default();
        if let Some(cache) = cache.as_mut().filter(|_| cache_ttl > 0) {
            remembered = cache.update(&name, &found, cache_ttl);
            metrics.record_remembered(is_excluded, &remembered);
        }
        if let Some(stats) = &stats {
            metrics.record_queries(is_excluded, stats);
        }
        let queries = stats.map_or(1, |stats| stats.queries);
        let longest_gap = stats.map_or(0, |stats| stats.longest_gap);
        if stats.is_some_and(|stats| stats.extra_addresses > 0) || !remembered.addresses.is_empty()
        {
            tracing::info!(
                "{name}: {queries} queries, {} addresses, longest gap {longest_gap}, {} remembered",
                found.len(),
                remembered.addresses.len(),
            );
        }

        for ip in found.into_iter().chain(remembered.addresses) {
            if let Some(id) = listed_id {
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

    let settings = Settings::from_args(&args);
    let max_ttl = settings.exclude.cache_ttl.max(settings.input.cache_ttl);
    let mut cache = args
        .cache
        .as_deref()
        .filter(|_| max_ttl > 0)
        .and_then(load_cache);

    let progress = tokio::spawn(log_progress(Arc::clone(&metrics)));
    let error_codes = resolve_names(
        plan_lookups(&names, &exclusions),
        &settings,
        &resolver,
        cache.as_mut().map(|(_, cache)| cache),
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
    if let Some((path, cache)) = &cache {
        if let Err(err) = cache.save(path, max_ttl) {
            tracing::error!("cannot write cache file '{}': {err}", path.display());
        }
    }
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
}
