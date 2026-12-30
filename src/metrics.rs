//! Shared metrics collection for the DNS resolver pipeline.
//!
//! All pipeline stages receive `Arc<Metrics>` and post counters and set
//! memberships through the typed API. The struct is lock-free for counters
//! (`AtomicU64`) and uses `Mutex<HashSet<String>>` only for the low-frequency
//! set-valued fields.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::cache::Remembered;
use crate::error::ResolveError;
use crate::exclusion::ExclusionReason;
use crate::resolver::QueryStats;

/// Thread-safe metrics collector shared across all pipeline stages via `Arc<Metrics>`.
///
/// Use `Metrics::new()` to create an instance, then pass it as `Arc<Metrics>`
/// to every pipeline stage and spawned task.
pub struct Metrics {
    resolved_domains: AtomicU64,
    resolved_ips: AtomicU64,
    excluded_lines: AtomicU64,
    covered_lines: AtomicU64,
    split_networks: AtomicU64,
    passthrough_ips: AtomicU64,
    passthrough_cidrs: AtomicU64,
    total_domains: AtomicU64,
    input_network_errors: AtomicU64,
    input_dns_server_errors: AtomicU64,
    input_invalid_domain_errors: AtomicU64,
    input_cname_chain_errors: AtomicU64,
    input_internal_errors: AtomicU64,
    excl_network_errors: AtomicU64,
    excl_dns_server_errors: AtomicU64,
    excl_invalid_domain_errors: AtomicU64,
    excl_cname_chain_errors: AtomicU64,
    excl_internal_errors: AtomicU64,
    duplicate_entries_removed: AtomicU64,
    duplicate_ips_collapsed: AtomicU64,
    matched_domain_entries: Mutex<HashSet<String>>,
    matched_cidr_entries: Mutex<HashSet<String>>,
    exclude_names: Mutex<NameStats>,
    input_names: Mutex<NameStats>,
    start: Mutex<Instant>,
}

/// What repeated queries and the cache did for the names of one list.
#[derive(Default)]
struct NameStats {
    /// Names that were queried repeatedly.
    names: u64,
    queries: u64,
    extra_addresses: u64,
    longest_gap: u32,
    at_maximum: u64,
    uses_cache: bool,
    remembered_addresses: usize,
    longest_absence: Option<u64>,
}

impl NameStats {
    /// Formats the summary lines. Features that were not used have none.
    fn summarise(&self, list: &str) -> String {
        let mut out = String::new();
        if self.names > 0 {
            out.push_str(&format!(
                "{:<17}{} for {} names ({:.1} per name), {} extra addresses, longest gap {}, {} at maximum\n",
                format!("{list} queries:"),
                self.queries,
                self.names,
                self.queries as f64 / self.names as f64,
                self.extra_addresses,
                self.longest_gap,
                self.at_maximum,
            ));
        }
        if self.uses_cache {
            let absence = match self.longest_absence.map(|seconds| seconds / 60) {
                None => String::new(),
                Some(minutes) if minutes < 120 => format!(", longest absence {minutes} min"),
                Some(minutes) => format!(", longest absence {} h", minutes / 60),
            };
            out.push_str(&format!(
                "{:<17}{} remembered addresses added{absence}\n",
                format!("{list} cache:"),
                self.remembered_addresses,
            ));
        }
        out
    }
}

impl Metrics {
    /// Creates a new instance with all counters at zero and the start instant
    /// set to `Instant::now()`.
    pub fn new() -> Self {
        Self {
            resolved_domains: AtomicU64::new(0),
            resolved_ips: AtomicU64::new(0),
            excluded_lines: AtomicU64::new(0),
            covered_lines: AtomicU64::new(0),
            split_networks: AtomicU64::new(0),
            passthrough_ips: AtomicU64::new(0),
            passthrough_cidrs: AtomicU64::new(0),
            total_domains: AtomicU64::new(0),
            input_network_errors: AtomicU64::new(0),
            input_dns_server_errors: AtomicU64::new(0),
            input_invalid_domain_errors: AtomicU64::new(0),
            input_cname_chain_errors: AtomicU64::new(0),
            input_internal_errors: AtomicU64::new(0),
            excl_network_errors: AtomicU64::new(0),
            excl_dns_server_errors: AtomicU64::new(0),
            excl_invalid_domain_errors: AtomicU64::new(0),
            excl_cname_chain_errors: AtomicU64::new(0),
            excl_internal_errors: AtomicU64::new(0),
            duplicate_entries_removed: AtomicU64::new(0),
            duplicate_ips_collapsed: AtomicU64::new(0),
            matched_domain_entries: Mutex::new(HashSet::new()),
            matched_cidr_entries: Mutex::new(HashSet::new()),
            exclude_names: Mutex::default(),
            input_names: Mutex::default(),
            start: Mutex::new(Instant::now()),
        }
    }

    /// Increments the resolved domain counter by one.
    pub fn add_resolved_domain(&self) {
        self.resolved_domains.fetch_add(1, Relaxed);
    }

    /// Increments the resolved IP counter by one.
    pub fn add_resolved_ip(&self) {
        self.resolved_ips.fetch_add(1, Relaxed);
    }

    fn name_stats(&self, is_excluded: bool) -> MutexGuard<'_, NameStats> {
        let stats = if is_excluded {
            &self.exclude_names
        } else {
            &self.input_names
        };
        stats.lock().unwrap()
    }

    /// Call this for each name that was queried repeatedly.
    pub fn record_queries(&self, is_excluded: bool, name: &QueryStats) {
        let mut stats = self.name_stats(is_excluded);
        stats.names += 1;
        stats.queries += u64::from(name.queries);
        stats.extra_addresses += u64::from(name.extra_addresses);
        stats.longest_gap = stats.longest_gap.max(name.longest_gap);
        stats.at_maximum += u64::from(name.at_maximum);
    }

    /// Call this for each name looked up in the cache.
    pub fn record_remembered(&self, is_excluded: bool, name: &Remembered) {
        let mut stats = self.name_stats(is_excluded);
        stats.uses_cache = true;
        stats.remembered_addresses += name.addresses.len();
        stats.longest_absence = stats.longest_absence.max(name.longest_absence);
    }

    /// Call this for each entry commented out because an active network
    /// contains it.
    pub fn add_covered_line(&self) {
        self.covered_lines.fetch_add(1, Relaxed);
    }

    /// Counts a network that was split around the exclusions inside it.
    pub fn add_split_network(&self) {
        self.split_networks.fetch_add(1, Relaxed);
    }

    /// Call this for each entry commented out by an exclusion.
    pub fn record_excluded_line(&self, reason: &ExclusionReason) {
        self.add_excluded_line();
        if reason.is_name {
            self.record_domain_entry_match(&reason.entry);
        } else {
            self.record_cidr_entry_match(&reason.entry);
        }
    }

    /// Increments the excluded line counter by one.
    pub fn add_excluded_line(&self) {
        self.excluded_lines.fetch_add(1, Relaxed);
    }

    /// Increments the passthrough IP counter by one.
    pub fn add_passthrough_ip(&self) {
        self.passthrough_ips.fetch_add(1, Relaxed);
    }

    /// Increments the passthrough CIDR counter by one.
    pub fn add_passthrough_cidr(&self) {
        self.passthrough_cidrs.fetch_add(1, Relaxed);
    }

    /// Increments the per-variant input domain error counter matching the
    /// variant of the given error.
    pub fn add_error(&self, err: &ResolveError) {
        match err {
            ResolveError::NetworkError(_) => self.input_network_errors.fetch_add(1, Relaxed),
            ResolveError::DnsServerError(_) => self.input_dns_server_errors.fetch_add(1, Relaxed),
            ResolveError::InvalidDomain(_) => {
                self.input_invalid_domain_errors.fetch_add(1, Relaxed)
            }
            ResolveError::CnameChainError(_) => self.input_cname_chain_errors.fetch_add(1, Relaxed),
            ResolveError::InternalError(_) => self.input_internal_errors.fetch_add(1, Relaxed),
        };
    }

    /// Increments the per-variant exclusion entry error counter matching the
    /// variant of the given error.
    pub fn add_exclusion_error(&self, err: &ResolveError) {
        match err {
            ResolveError::NetworkError(_) => self.excl_network_errors.fetch_add(1, Relaxed),
            ResolveError::DnsServerError(_) => self.excl_dns_server_errors.fetch_add(1, Relaxed),
            ResolveError::InvalidDomain(_) => self.excl_invalid_domain_errors.fetch_add(1, Relaxed),
            ResolveError::CnameChainError(_) => self.excl_cname_chain_errors.fetch_add(1, Relaxed),
            ResolveError::InternalError(_) => self.excl_internal_errors.fetch_add(1, Relaxed),
        };
    }

    /// Records the number of duplicate input entries removed during parsing.
    pub fn add_duplicate_entries_removed(&self, count: u64) {
        self.duplicate_entries_removed.fetch_add(count, Relaxed);
    }

    /// Records the number of duplicate resolved IPs collapsed during dedup.
    pub fn record_duplicate_ips_collapsed(&self, count: u64) {
        self.duplicate_ips_collapsed.fetch_add(count, Relaxed);
    }

    /// Inserts the entry into the matched domain entries set.
    pub fn record_domain_entry_match(&self, entry: &str) {
        self.matched_domain_entries
            .lock()
            .unwrap()
            .insert(entry.to_owned());
    }

    /// Inserts the entry into the matched CIDR entries set.
    pub fn record_cidr_entry_match(&self, entry: &str) {
        self.matched_cidr_entries
            .lock()
            .unwrap()
            .insert(entry.to_owned());
    }

    /// Stores the total domain count for progress reporting.
    pub fn set_total_domains(&self, count: u64) {
        self.total_domains.store(count, Relaxed);
    }

    /// Returns the current resolved domain counter value.
    pub fn resolved_domain_count(&self) -> u64 {
        self.resolved_domains.load(Relaxed)
    }

    /// Returns the stored total domain count.
    pub fn total_domain_count(&self) -> u64 {
        self.total_domains.load(Relaxed)
    }

    /// Resets the start instant to `Instant::now()`.
    ///
    /// Call this in `main()` after CLI parsing to exclude parsing time from
    /// the reported duration.
    pub fn start_timer(&self) {
        *self.start.lock().unwrap() = Instant::now();
    }

    /// Returns the wall-clock duration since the last `start_timer()` call
    /// (or since construction if `start_timer()` was never called).
    pub fn elapsed(&self) -> Duration {
        self.start.lock().unwrap().elapsed()
    }

    /// Returns the duplicate entries removed count (test-only accessor).
    #[cfg(test)]
    pub fn duplicate_entries_removed(&self) -> u64 {
        self.duplicate_entries_removed.load(Relaxed)
    }

    /// Reads all internal counters and set cardinalities and returns the
    /// formatted execution summary string.
    ///
    /// The `Dedup:` line is omitted when no duplicate entries were removed.
    /// The `Failed:` line and its sub-lines are omitted when the corresponding
    /// counts are zero. Error types with zero count are omitted from each
    /// breakdown.
    pub fn summarise(&self) -> String {
        let resolved_domains = self.resolved_domains.load(Relaxed);
        let resolved_ips = self.resolved_ips.load(Relaxed);
        let excluded_lines = self.excluded_lines.load(Relaxed);
        let covered_lines = self.covered_lines.load(Relaxed);
        let split_networks = self.split_networks.load(Relaxed);
        let passthrough_ips = self.passthrough_ips.load(Relaxed);
        let passthrough_cidrs = self.passthrough_cidrs.load(Relaxed);
        let matched_domains = self.matched_domain_entries.lock().unwrap().len() as u64;
        let matched_cidrs = self.matched_cidr_entries.lock().unwrap().len() as u64;
        let elapsed = self.elapsed();
        let secs = elapsed.as_secs_f64();

        let input_errors = [
            (self.input_network_errors.load(Relaxed), "network"),
            (self.input_dns_server_errors.load(Relaxed), "DNS server"),
            (self.input_invalid_domain_errors.load(Relaxed), "invalid"),
            (self.input_cname_chain_errors.load(Relaxed), "CNAME chain"),
            (self.input_internal_errors.load(Relaxed), "internal"),
        ];
        let excl_errors = [
            (self.excl_network_errors.load(Relaxed), "network"),
            (self.excl_dns_server_errors.load(Relaxed), "DNS server"),
            (self.excl_invalid_domain_errors.load(Relaxed), "invalid"),
            (self.excl_cname_chain_errors.load(Relaxed), "CNAME chain"),
            (self.excl_internal_errors.load(Relaxed), "internal"),
        ];

        let input_fail_total: u64 = input_errors.iter().map(|(c, _)| c).sum();
        let excl_fail_total: u64 = excl_errors.iter().map(|(c, _)| c).sum();

        let duplicate_entries_removed = self.duplicate_entries_removed.load(Relaxed);
        let duplicate_ips_collapsed = self.duplicate_ips_collapsed.load(Relaxed);

        let mut out = String::new();

        // Resolved line
        out.push_str(&format!(
            "Resolved:  {resolved_domains} domains, {resolved_ips} IPs\n"
        ));

        // Dedup line (omitted when both counters are zero)
        match (duplicate_entries_removed > 0, duplicate_ips_collapsed > 0) {
            (true, true) => {
                out.push_str(&format!(
                    "Dedup:     {duplicate_entries_removed} input entries removed, {duplicate_ips_collapsed} duplicate IPs collapsed\n"
                ));
            }
            (false, true) => {
                out.push_str(&format!(
                    "Dedup:     {duplicate_ips_collapsed} duplicate IPs collapsed\n"
                ));
            }
            (true, false) => {
                out.push_str(&format!(
                    "Dedup:     {duplicate_entries_removed} input entries removed\n"
                ));
            }
            (false, false) => {}
        }

        // Lines about repeated queries and the cache (omitted when not used)
        out.push_str(&self.name_stats(true).summarise("Exclude"));
        out.push_str(&self.name_stats(false).summarise("Input"));

        // Excluded line
        if excluded_lines == 0 {
            out.push_str("Excluded:  0 IPs\n");
        } else {
            out.push_str(&format!(
                "Excluded:  {excluded_lines} IPs ({matched_domains} domains, {matched_cidrs} CIDR)\n"
            ));
        }

        // Split line (omitted when zero)
        if split_networks > 0 {
            out.push_str(&format!("Split:     {split_networks} networks\n"));
        }

        // Covered line (omitted when zero)
        if covered_lines > 0 {
            out.push_str(&format!("Covered:   {covered_lines} entries\n"));
        }

        // Passthrough line (always emitted for consistency with Resolved line)
        out.push_str(&format!(
            "Passthrough: {passthrough_ips} IPs, {passthrough_cidrs} CIDRs\n"
        ));

        // Failed lines
        if input_fail_total > 0 || excl_fail_total > 0 {
            if input_fail_total > 0 {
                let breakdown = format_error_breakdown(&input_errors);
                out.push_str(&format!(
                    "Failed:    {input_fail_total} input domains ({breakdown})\n"
                ));
            }
            if excl_fail_total > 0 {
                if input_fail_total > 0 {
                    // Second sub-line: 11 spaces indent to align with first sub-line
                    let breakdown = format_error_breakdown(&excl_errors);
                    out.push_str(&format!(
                        "           {excl_fail_total} exclusion entries ({breakdown})\n"
                    ));
                } else {
                    // Only exclusion failures, no input failures: this is the first sub-line
                    let breakdown = format_error_breakdown(&excl_errors);
                    out.push_str(&format!(
                        "Failed:    {excl_fail_total} exclusion entries ({breakdown})\n"
                    ));
                }
            }
        }

        // Time line
        out.push_str(&format!("Time:      {secs:.1}s"));

        out
    }
}

/// Formats a per-error-type breakdown string, omitting types with zero count.
///
/// Returns a comma-separated list like `2 network, 1 DNS server`.
fn format_error_breakdown(errors: &[(u64, &str)]) -> String {
    let parts: Vec<String> = errors
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, label)| format!("{count} {label}"))
        .collect();
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Unit tests for Metrics helper methods ─────────────────────────

    /// Verifies that `set_total_domains` stores a value retrievable via
    /// `total_domain_count`, confirming the atomic store/load round-trip.
    #[test]
    fn total_domains_round_trip() {
        let m = Metrics::new();
        assert_eq!(m.total_domain_count(), 0);
        m.set_total_domains(42);
        assert_eq!(m.total_domain_count(), 42);
        m.set_total_domains(0);
        assert_eq!(m.total_domain_count(), 0);
    }

    /// Verifies that `elapsed()` returns a non-zero duration after a short
    /// sleep, confirming the `Mutex<Instant>` timing mechanism works.
    #[test]
    fn elapsed_returns_nonzero_after_delay() {
        let m = Metrics::new();
        m.start_timer();
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(m.elapsed() > std::time::Duration::ZERO);
    }

    /// Verifies that `summarise()` omits the "Failed:" line entirely when
    /// all input and exclusion error counts are zero.
    #[test]
    fn summary_omits_failed_when_no_errors() {
        let m = Metrics::new();
        m.set_total_domains(5);
        for _ in 0..5 {
            m.add_resolved_domain();
        }
        for _ in 0..10 {
            m.add_resolved_ip();
        }
        let summary = m.summarise();
        assert!(
            !summary.contains("Failed:"),
            "summary should omit Failed: line when all error counts are zero, got:\n{summary}"
        );
    }

    /// Verifies that `summarise()` shows "Excluded:  0 IPs" with no
    /// parenthetical breakdown when the excluded count is zero.
    #[test]
    fn summary_excluded_zero_no_breakdown() {
        let m = Metrics::new();
        // Record some domain/CIDR entry matches but zero excluded lines
        m.record_domain_entry_match("*.example.com");
        m.record_cidr_entry_match("10.0.0.0/8");
        let summary = m.summarise();
        assert!(
            summary.contains("Excluded:  0 IPs"),
            "summary should show 'Excluded:  0 IPs', got:\n{summary}"
        );
        // Ensure no breakdown parenthetical appears on the Excluded line
        let excluded_line = summary
            .lines()
            .find(|l| l.starts_with("Excluded:"))
            .unwrap();
        assert!(
            !excluded_line.contains('('),
            "excluded line should have no breakdown when count is zero, got: {excluded_line}"
        );
    }

    /// Verifies that `summarise()` includes the "Dedup:" line with only
    /// the entries-removed counter when `duplicate_entries_removed` is
    /// greater than zero but `duplicate_ips_collapsed` is zero.
    #[test]
    fn summary_dedup_entries_only() {
        let m = Metrics::new();
        m.add_duplicate_entries_removed(42);
        let summary = m.summarise();
        assert!(
            summary.contains("Dedup:     42 input entries removed"),
            "summary should include entries-only Dedup: line, got:\n{summary}"
        );
        assert!(
            !summary.contains("duplicate IPs collapsed"),
            "summary should not mention IPs collapsed when count is zero, got:\n{summary}"
        );
    }

    /// Verifies that `summarise()` omits the "Dedup:" line entirely when
    /// `duplicate_entries_removed` is zero.
    #[test]
    fn summary_omits_dedup_when_zero() {
        let m = Metrics::new();
        let summary = m.summarise();
        assert!(
            !summary.contains("Dedup:"),
            "summary should omit Dedup: line when count is zero, got:\n{summary}"
        );
    }

    /// Verifies that `summarise()` renders the combined Dedup line when
    /// both `duplicate_entries_removed` and `duplicate_ips_collapsed` are
    /// greater than zero.
    #[test]
    fn summary_dedup_both_counters() {
        let m = Metrics::new();
        m.add_duplicate_entries_removed(10);
        m.record_duplicate_ips_collapsed(5);
        let summary = m.summarise();
        assert!(
            summary.contains("Dedup:     10 input entries removed, 5 duplicate IPs collapsed"),
            "summary should include combined Dedup: line, got:\n{summary}"
        );
    }

    /// Verifies that `summarise()` renders only the IPs-collapsed counter
    /// when `duplicate_ips_collapsed` is greater than zero but
    /// `duplicate_entries_removed` is zero.
    #[test]
    fn summary_dedup_ips_only() {
        let m = Metrics::new();
        m.record_duplicate_ips_collapsed(7);
        let summary = m.summarise();
        assert!(
            summary.contains("Dedup:     7 duplicate IPs collapsed"),
            "summary should include IPs-only Dedup: line, got:\n{summary}"
        );
        assert!(
            !summary.contains("input entries removed"),
            "summary should not mention entries removed when count is zero, got:\n{summary}"
        );
    }

    /// Adds a different number of errors of each type, with `add`.
    fn add_errors(first: u64, add: impl Fn(&ResolveError)) {
        let errors = [
            ResolveError::NetworkError(String::new()),
            ResolveError::DnsServerError(String::new()),
            ResolveError::InvalidDomain(String::new()),
            ResolveError::CnameChainError(String::new()),
            ResolveError::InternalError(String::new()),
        ];
        for (count, err) in (first..).zip(&errors) {
            (0..count).for_each(|_| add(err));
        }
    }

    /// Every counter has a different value, so that a mix-up shows.
    #[test]
    fn summary_shows_every_counter() {
        let m = Metrics::new();
        (0..20).for_each(|_| m.add_resolved_domain());
        (0..30).for_each(|_| m.add_resolved_ip());
        m.add_duplicate_entries_removed(40);
        m.record_duplicate_ips_collapsed(50);
        (0..16).for_each(|_| m.add_excluded_line());
        for entry in ["a.example", "b.example", "a.example"] {
            m.record_domain_entry_match(entry);
        }
        m.record_cidr_entry_match("192.0.2.0/24");
        (0..21).for_each(|_| m.add_split_network());
        (0..17).for_each(|_| m.add_covered_line());
        (0..18).for_each(|_| m.add_passthrough_ip());
        (0..19).for_each(|_| m.add_passthrough_cidr());
        add_errors(1, |err| m.add_error(err));
        add_errors(6, |err| m.add_exclusion_error(err));

        let summary = m.summarise();
        let (counters, time) = summary.rsplit_once('\n').unwrap();
        assert_eq!(
            counters,
            "\
Resolved:  20 domains, 30 IPs
Dedup:     40 input entries removed, 50 duplicate IPs collapsed
Excluded:  16 IPs (2 domains, 1 CIDR)
Split:     21 networks
Covered:   17 entries
Passthrough: 18 IPs, 19 CIDRs
Failed:    15 input domains (1 network, 2 DNS server, 3 invalid, 4 CNAME chain, 5 internal)
           40 exclusion entries (6 network, 7 DNS server, 8 invalid, 9 CNAME chain, 10 internal)"
        );
        assert!(time.starts_with("Time:"), "{time}");
    }

    #[test]
    fn summary_with_only_exclusion_errors() {
        let m = Metrics::new();
        m.add_exclusion_error(&ResolveError::NetworkError(String::new()));
        let summary = m.summarise();
        assert!(
            summary.contains("\nFailed:    1 exclusion entries (1 network)\n"),
            "{summary}"
        );
    }
}
