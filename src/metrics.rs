//! Shared metrics collection for the DNS resolver pipeline.
//!
//! All pipeline stages receive `Arc<Metrics>` and post counters and set
//! memberships through the typed API. The struct is lock-free for counters
//! (`AtomicU64`) and uses `Mutex<HashSet<String>>` only for the low-frequency
//! set-valued fields.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::ResolveError;
use crate::exclusion::ExclusionReason;

/// Thread-safe metrics collector shared across all pipeline stages via `Arc<Metrics>`.
///
/// Use `Metrics::new()` to create an instance, then pass it as `Arc<Metrics>`
/// to every pipeline stage and spawned task.
pub struct Metrics {
    resolved_domains: AtomicU64,
    resolved_ips: AtomicU64,
    excluded_lines: AtomicU64,
    covered_lines: AtomicU64,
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
    start: Mutex<Instant>,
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

    /// Call this for each entry commented out because an active network
    /// contains it.
    pub fn add_covered_line(&self) {
        self.covered_lines.fetch_add(1, Relaxed);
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

        // Excluded line
        if excluded_lines == 0 {
            out.push_str("Excluded:  0 IPs\n");
        } else {
            out.push_str(&format!(
                "Excluded:  {excluded_lines} IPs ({matched_domains} domains, {matched_cidrs} CIDR)\n"
            ));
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

    use proptest::prelude::*;

    /// Parsed summary values extracted from the output of `Metrics::summarise()`.
    ///
    /// Used exclusively by the round-trip property test to verify that the
    /// formatted summary can be parsed back into the original counter values.
    struct ParsedSummary {
        resolved_domains: u64,
        resolved_ips: u64,
        duplicate_entries_removed: u64,
        duplicate_ips_collapsed: u64,
        excluded_lines: u64,
        matched_domains: u64,
        matched_cidrs: u64,
        passthrough_ips: u64,
        passthrough_cidrs: u64,
        input_network: u64,
        input_dns_server: u64,
        input_invalid: u64,
        input_cname_chain: u64,
        input_internal: u64,
        excl_network: u64,
        excl_dns_server: u64,
        excl_invalid: u64,
        excl_cname_chain: u64,
        excl_internal: u64,
    }

    /// Extracts a u64 from the first decimal number found in the text.
    fn parse_first_u64(text: &str) -> u64 {
        let start = text.find(|c: char| c.is_ascii_digit()).unwrap();
        let end = text[start..]
            .find(|c: char| !c.is_ascii_digit())
            .map_or(text.len(), |e| start + e);
        text[start..end].parse().unwrap()
    }

    /// Parses a per-error-type breakdown parenthetical like
    /// `(2 network, 1 DNS server, 3 CNAME chain)` into the five error type
    /// counts. Types not mentioned in the breakdown are returned as zero.
    fn parse_error_breakdown(breakdown: &str) -> [u64; 5] {
        let mut counts = [0u64; 5];
        let labels = [
            "network",
            "DNS server",
            "invalid",
            "CNAME chain",
            "internal",
        ];
        for (i, label) in labels.iter().enumerate() {
            // Match "N label" where label may be followed by comma, paren, or end
            let pattern = format!("(\\d+) {label}");
            if let Some(cap) = find_labeled_count(&pattern, breakdown) {
                counts[i] = cap;
            }
        }
        counts
    }

    /// Finds the first match of `(\d+) <suffix>` in the text and returns the
    /// captured number. Uses simple string searching to avoid a regex dependency.
    fn find_labeled_count(pattern_label: &str, text: &str) -> Option<u64> {
        // pattern_label is like "(\d+) network" — extract the label after "(\d+) "
        let label = &pattern_label[6..];
        let idx = text.find(label)?;
        // Walk backwards from the space before the label to find the number
        let before = &text[..idx].trim_end();
        let num_start = before
            .rfind(|c: char| !c.is_ascii_digit())
            .map_or(0, |i| i + 1);
        before[num_start..].parse().ok()
    }

    /// Parses the output of `Metrics::summarise()` into a `ParsedSummary`.
    ///
    /// Skips the `Time:` line as it is non-deterministic.
    fn parse_summary(summary: &str) -> ParsedSummary {
        let lines: Vec<&str> = summary.lines().collect();

        // Resolved line: "Resolved:  N domains, M IPs"
        let resolved_line = lines[0];
        let resolved_domains = parse_first_u64(resolved_line);
        let after_domains = resolved_line.find("domains,").unwrap() + "domains, ".len();
        let resolved_ips = parse_first_u64(&resolved_line[after_domains..]);

        // Dedup line (optional, four states):
        //   "Dedup:     N input entries removed, M duplicate IPs collapsed"
        //   "Dedup:     M duplicate IPs collapsed"
        //   "Dedup:     N input entries removed"
        //   (omitted when both zero)
        let mut line_idx = 1;
        let mut duplicate_entries_removed = 0u64;
        let mut duplicate_ips_collapsed = 0u64;
        if line_idx < lines.len() && lines[line_idx].starts_with("Dedup:") {
            let dedup_line = lines[line_idx];
            if let Some(entries_pos) = dedup_line.find("input entries removed") {
                let before_entries = &dedup_line[..entries_pos];
                duplicate_entries_removed = parse_first_u64(before_entries);
            }
            if let Some(ips_pos) = dedup_line.find("duplicate IPs collapsed") {
                let before_ips = &dedup_line[..ips_pos];
                // Find the last number before "duplicate IPs collapsed"
                let trimmed = before_ips.trim_end();
                let num_end = trimmed.len();
                let num_start = trimmed
                    .rfind(|c: char| !c.is_ascii_digit())
                    .map_or(0, |i| i + 1);
                duplicate_ips_collapsed = trimmed[num_start..num_end].parse().unwrap();
            }
            line_idx += 1;
        }

        // Excluded line: "Excluded:  0 IPs" or "Excluded:  N IPs (M domains, K CIDR)"
        let excluded_line = lines[line_idx];
        line_idx += 1;
        let excluded_lines = parse_first_u64(excluded_line);
        let (matched_domains, matched_cidrs) = if let Some(paren_start) = excluded_line.find('(') {
            let paren_content = &excluded_line[paren_start..];
            let md = parse_first_u64(paren_content);
            let after_domains_kw = paren_content.find("domains,").unwrap() + "domains, ".len();
            let mc = parse_first_u64(&paren_content[after_domains_kw..]);
            (md, mc)
        } else {
            (0, 0)
        };

        // Passthrough line: "Passthrough: N IPs, M CIDRs"
        let passthrough_line = lines[line_idx];
        line_idx += 1;
        let passthrough_ips = parse_first_u64(passthrough_line);
        let after_ips = passthrough_line.find("IPs,").unwrap() + "IPs, ".len();
        let passthrough_cidrs = parse_first_u64(&passthrough_line[after_ips..]);

        // Failed lines: optional
        let mut input_errors = [0u64; 5];
        let mut excl_errors = [0u64; 5];

        if line_idx < lines.len() && !lines[line_idx].starts_with("Time:") {
            let failed_line = lines[line_idx];
            if failed_line.contains("input domains") {
                let paren_start = failed_line.find('(').unwrap();
                input_errors = parse_error_breakdown(&failed_line[paren_start..]);
                line_idx += 1;
            }
            if line_idx < lines.len() && !lines[line_idx].starts_with("Time:") {
                let excl_line = lines[line_idx];
                if excl_line.contains("exclusion entries") {
                    let paren_start = excl_line.find('(').unwrap();
                    excl_errors = parse_error_breakdown(&excl_line[paren_start..]);
                }
            }
        }

        ParsedSummary {
            resolved_domains,
            resolved_ips,
            duplicate_entries_removed,
            duplicate_ips_collapsed,
            excluded_lines,
            matched_domains,
            matched_cidrs,
            passthrough_ips,
            passthrough_cidrs,
            input_network: input_errors[0],
            input_dns_server: input_errors[1],
            input_invalid: input_errors[2],
            input_cname_chain: input_errors[3],
            input_internal: input_errors[4],
            excl_network: excl_errors[0],
            excl_dns_server: excl_errors[1],
            excl_invalid: excl_errors[2],
            excl_cname_chain: excl_errors[3],
            excl_internal: excl_errors[4],
        }
    }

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

    proptest! {
        /// Error variant counter correctness
        #[test]
        fn error_variant_counter_correctness(
            net_count in 0u64..50,
            dns_count in 0u64..50,
            inv_count in 0u64..50,
            cname_count in 0u64..50,
            int_count in 0u64..50,
        ) {
            let m = Metrics::new();
            let total = net_count + dns_count + inv_count + cname_count + int_count;

            // add_error: input domain error counters
            for _ in 0..net_count {
                m.add_error(&ResolveError::NetworkError("t".into()));
            }
            for _ in 0..dns_count {
                m.add_error(&ResolveError::DnsServerError("t".into()));
            }
            for _ in 0..inv_count {
                m.add_error(&ResolveError::InvalidDomain("t".into()));
            }
            for _ in 0..cname_count {
                m.add_error(&ResolveError::CnameChainError("t".into()));
            }
            for _ in 0..int_count {
                m.add_error(&ResolveError::InternalError("t".into()));
            }

            prop_assert_eq!(m.input_network_errors.load(Relaxed), net_count);
            prop_assert_eq!(m.input_dns_server_errors.load(Relaxed), dns_count);
            prop_assert_eq!(m.input_invalid_domain_errors.load(Relaxed), inv_count);
            prop_assert_eq!(m.input_cname_chain_errors.load(Relaxed), cname_count);
            prop_assert_eq!(m.input_internal_errors.load(Relaxed), int_count);

            let sum = m.input_network_errors.load(Relaxed)
                + m.input_dns_server_errors.load(Relaxed)
                + m.input_invalid_domain_errors.load(Relaxed)
                + m.input_cname_chain_errors.load(Relaxed)
                + m.input_internal_errors.load(Relaxed);
            prop_assert_eq!(sum, total);

            // add_exclusion_error: exclusion entry error counters
            let m2 = Metrics::new();

            for _ in 0..net_count {
                m2.add_exclusion_error(&ResolveError::NetworkError("t".into()));
            }
            for _ in 0..dns_count {
                m2.add_exclusion_error(&ResolveError::DnsServerError("t".into()));
            }
            for _ in 0..inv_count {
                m2.add_exclusion_error(&ResolveError::InvalidDomain("t".into()));
            }
            for _ in 0..cname_count {
                m2.add_exclusion_error(&ResolveError::CnameChainError("t".into()));
            }
            for _ in 0..int_count {
                m2.add_exclusion_error(&ResolveError::InternalError("t".into()));
            }

            prop_assert_eq!(m2.excl_network_errors.load(Relaxed), net_count);
            prop_assert_eq!(m2.excl_dns_server_errors.load(Relaxed), dns_count);
            prop_assert_eq!(m2.excl_invalid_domain_errors.load(Relaxed), inv_count);
            prop_assert_eq!(m2.excl_cname_chain_errors.load(Relaxed), cname_count);
            prop_assert_eq!(m2.excl_internal_errors.load(Relaxed), int_count);

            let excl_sum = m2.excl_network_errors.load(Relaxed)
                + m2.excl_dns_server_errors.load(Relaxed)
                + m2.excl_invalid_domain_errors.load(Relaxed)
                + m2.excl_cname_chain_errors.load(Relaxed)
                + m2.excl_internal_errors.load(Relaxed);
            prop_assert_eq!(excl_sum, total);
        }

        /// Summary round-trip with passthrough counters and four-state Dedup line
        #[test]
        fn summary_round_trip(
            resolved_domains in 0u64..100,
            resolved_ips in 0u64..100,
            duplicate_entries_removed in 0u64..100,
            duplicate_ips_collapsed in 0u64..100,
            excluded_lines in 0u64..100,
            passthrough_ips in 0u64..100,
            passthrough_cidrs in 0u64..100,
            domain_set_size in 0usize..20,
            cidr_set_size in 0usize..20,
            input_network in 0u64..50,
            input_dns_server in 0u64..50,
            input_invalid in 0u64..50,
            input_cname_chain in 0u64..50,
            input_internal in 0u64..50,
            excl_network in 0u64..50,
            excl_dns_server in 0u64..50,
            excl_invalid in 0u64..50,
            excl_cname_chain in 0u64..50,
            excl_internal in 0u64..50,
        ) {
            let m = Metrics::new();

            for _ in 0..resolved_domains {
                m.add_resolved_domain();
            }
            for _ in 0..resolved_ips {
                m.add_resolved_ip();
            }
            for _ in 0..excluded_lines {
                m.add_excluded_line();
            }
            m.add_duplicate_entries_removed(duplicate_entries_removed);
            m.record_duplicate_ips_collapsed(duplicate_ips_collapsed);
            for _ in 0..passthrough_ips {
                m.add_passthrough_ip();
            }
            for _ in 0..passthrough_cidrs {
                m.add_passthrough_cidr();
            }

            // Populate sets with unique entries
            for i in 0..domain_set_size {
                m.record_domain_entry_match(&format!("domain-{i}"));
            }
            for i in 0..cidr_set_size {
                m.record_cidr_entry_match(&format!("cidr-{i}"));
            }

            // Populate error counters via typed error instances
            for _ in 0..input_network {
                m.add_error(&ResolveError::NetworkError("t".into()));
            }
            for _ in 0..input_dns_server {
                m.add_error(&ResolveError::DnsServerError("t".into()));
            }
            for _ in 0..input_invalid {
                m.add_error(&ResolveError::InvalidDomain("t".into()));
            }
            for _ in 0..input_cname_chain {
                m.add_error(&ResolveError::CnameChainError("t".into()));
            }
            for _ in 0..input_internal {
                m.add_error(&ResolveError::InternalError("t".into()));
            }
            for _ in 0..excl_network {
                m.add_exclusion_error(&ResolveError::NetworkError("t".into()));
            }
            for _ in 0..excl_dns_server {
                m.add_exclusion_error(&ResolveError::DnsServerError("t".into()));
            }
            for _ in 0..excl_invalid {
                m.add_exclusion_error(&ResolveError::InvalidDomain("t".into()));
            }
            for _ in 0..excl_cname_chain {
                m.add_exclusion_error(&ResolveError::CnameChainError("t".into()));
            }
            for _ in 0..excl_internal {
                m.add_exclusion_error(&ResolveError::InternalError("t".into()));
            }

            let summary = m.summarise();
            let parsed = parse_summary(&summary);

            prop_assert_eq!(parsed.resolved_domains, resolved_domains);
            prop_assert_eq!(parsed.resolved_ips, resolved_ips);
            prop_assert_eq!(parsed.duplicate_entries_removed, duplicate_entries_removed);
            prop_assert_eq!(parsed.duplicate_ips_collapsed, duplicate_ips_collapsed);
            prop_assert_eq!(parsed.excluded_lines, excluded_lines);
            prop_assert_eq!(parsed.passthrough_ips, passthrough_ips);
            prop_assert_eq!(parsed.passthrough_cidrs, passthrough_cidrs);

            // When excluded_lines is 0, the summary shows "Excluded:  0 IPs"
            // with no breakdown, so set cardinalities cannot be recovered.
            if excluded_lines > 0 {
                prop_assert_eq!(parsed.matched_domains, domain_set_size as u64);
                prop_assert_eq!(parsed.matched_cidrs, cidr_set_size as u64);
            }
            prop_assert_eq!(parsed.input_network, input_network);
            prop_assert_eq!(parsed.input_dns_server, input_dns_server);
            prop_assert_eq!(parsed.input_invalid, input_invalid);
            prop_assert_eq!(parsed.input_cname_chain, input_cname_chain);
            prop_assert_eq!(parsed.input_internal, input_internal);
            prop_assert_eq!(parsed.excl_network, excl_network);
            prop_assert_eq!(parsed.excl_dns_server, excl_dns_server);
            prop_assert_eq!(parsed.excl_invalid, excl_invalid);
            prop_assert_eq!(parsed.excl_cname_chain, excl_cname_chain);
            prop_assert_eq!(parsed.excl_internal, excl_internal);
        }
    }
}
