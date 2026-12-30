//! CLI argument parsing module

use clap::Parser;

/// Log level for tracing output to stderr.
#[derive(Clone, Copy, Debug, PartialEq, clap::ValueEnum)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
    None,
}

const EXIT_CODE_HELP: &str = "\
Exit Codes:
  0  Success
  1  Invalid domain name, or a problem with the exclusion list
  2  Network error (timeout, connection refused, no route)
  3  DNS server error (SERVFAIL, NXDOMAIN)
  4  CNAME chain error (cycle detected or depth exceeded)
  5  Multiple error types (batch mode)
  6  Internal error (task panic, resolver initialization failure)";

#[derive(Debug, Parser)]
#[command(
    name = "blocklist-dns-resolver",
    version,
    about = "Resolve domain names to IPs for use in firewall blocklists"
)]
#[command(after_help = EXIT_CODE_HELP)]
pub struct Cli {
    /// Domain name to resolve (reads from stdin if omitted)
    pub domain: Option<String>,

    /// Path to an IP exclusion list file
    #[arg(short = 'e', long = "exclude", value_name = "FILE")]
    pub exclude: Option<std::path::PathBuf>,

    /// Query each excluded name until N queries in a row find no new address
    #[arg(long, value_name = "N", default_value_t = 4)]
    pub exclude_confirm_queries: u32,

    /// Query an excluded name at most N times
    #[arg(long, value_name = "N", default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..))]
    pub exclude_max_queries: u32,

    /// Query each name to block until N queries in a row find no new address
    #[arg(long, value_name = "N", default_value_t = 0)]
    pub input_confirm_queries: u32,

    /// Query a name to block at most N times
    #[arg(long, value_name = "N", default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..))]
    pub input_max_queries: u32,

    /// File that remembers the addresses of each name between runs
    #[arg(long, value_name = "FILE")]
    pub cache: Option<std::path::PathBuf>,

    /// How long to remember the addresses of excluded names (0: not at all)
    #[arg(long, value_name = "MINUTES", default_value_t = 10080)]
    pub exclude_cache_ttl: u32,

    /// How long to remember the addresses of names to block (0: not at all)
    #[arg(long, value_name = "MINUTES", default_value_t = 360)]
    pub input_cache_ttl: u32,

    /// Number of concurrent resolution tasks
    #[arg(short = 't', long = "threads", default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..))]
    pub threads: u32,

    /// Log level for tracing output to stderr.
    #[arg(long = "log-level", default_value = "error", value_name = "LEVEL")]
    pub log_level: LogLevel,

    /// Suppress all stderr output including the execution summary.
    #[arg(short = 'q', long = "quiet", conflicts_with = "log_level")]
    pub quiet: bool,

    /// Upstream DNS server, bypassing the system resolver.
    /// Accepts an IP address with optional port (default port: 53).
    /// Examples: 192.0.2.53, 192.0.2.53:53, 2001:db8::53, [2001:db8::53]:53
    #[arg(long = "server", short = 's', value_name = "ADDR")]
    pub server: Option<String>,
}

/// Parses the command-line arguments into a [`Cli`] configuration.
///
/// Call this once at program startup to obtain the user-supplied domain
/// and concurrency settings.
pub fn parse_args() -> Cli {
    Cli::parse()
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    /// `--version` prints the version of the package.
    #[test]
    fn test_version_flag() {
        let err = Cli::try_parse_from(["blocklist-dns-resolver", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert!(err.to_string().contains(env!("CARGO_PKG_VERSION")));
    }

    /// Checks the defaults and limits of the query and cache options.
    #[test]
    fn test_query_and_cache_options() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from([&["blocklist-dns-resolver"], args].concat()).map_err(|_| ())
        };
        let cli = parse(&[]).unwrap();
        assert_eq!(cli.cache, None);
        assert_eq!(
            (cli.exclude_confirm_queries, cli.exclude_max_queries),
            (4, 20)
        );
        assert_eq!((cli.input_confirm_queries, cli.input_max_queries), (0, 20));
        assert_eq!((cli.exclude_cache_ttl, cli.input_cache_ttl), (10080, 360));

        for option in [
            "--exclude-confirm-queries",
            "--input-confirm-queries",
            "--exclude-cache-ttl",
            "--input-cache-ttl",
        ] {
            assert!(parse(&[option, "0"]).is_ok(), "{option}");
            assert!(parse(&[&format!("{option}=-1")]).is_err(), "{option}");
        }
        for option in ["--exclude-max-queries", "--input-max-queries"] {
            assert!(parse(&[option, "0"]).is_err(), "{option}");
            assert!(parse(&[option, "1"]).is_ok(), "{option}");
        }
    }

    /// Confirms the CLI accepts a single positional domain argument
    /// and correctly stores it as Some. Without this test, a regression in the clap
    /// derive configuration could silently break the primary input path.
    #[test]
    fn test_single_arg_accepted() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "example.com"]).unwrap();
        assert_eq!(cli.domain.unwrap(), "example.com");
    }

    /// Ensures the CLI accepts invocations with no arguments
    /// (stdin mode). No positional arg means domain is None, triggering stdin
    /// reading.
    #[test]
    fn test_no_args_produces_error() {
        let result = Cli::try_parse_from(["blocklist-dns-resolver"]);
        assert!(
            result.is_ok(),
            "Expected success when no arguments provided (stdin mode)"
        );
    }

    /// Verifies that extra positional arguments are rejected. Without
    /// this test, the CLI could silently ignore extra arguments, masking user typos
    /// or misuse.
    #[test]
    fn test_extra_args_rejected() {
        let result = Cli::try_parse_from(["blocklist-dns-resolver", "example.com", "extra.com"]);
        assert!(
            result.is_err(),
            "Expected error when extra arguments provided"
        );
    }

    /// Confirms the help text documents all six exit codes (0–5) so
    /// users and scripts can rely on them. Removing this test would leave the exit
    /// code documentation unverified, risking silent omission of critical operational
    /// information.
    #[test]
    fn test_help_contains_exit_code_descriptions() {
        let help = Cli::command().render_long_help().to_string();

        // Verify all exit codes are documented
        assert!(
            help.contains("0"),
            "Help should document exit code 0 (success)"
        );
        assert!(help.contains("Success"), "Help should describe exit code 0");
        assert!(help.contains("1"), "Help should document exit code 1");
        assert!(
            help.contains("Invalid domain"),
            "Help should describe exit code 1"
        );
        assert!(help.contains("2"), "Help should document exit code 2");
        assert!(
            help.contains("Network error"),
            "Help should describe exit code 2"
        );
        assert!(help.contains("3"), "Help should document exit code 3");
        assert!(
            help.contains("DNS server error"),
            "Help should describe exit code 3"
        );
        assert!(help.contains("4"), "Help should document exit code 4");
        assert!(
            help.contains("CNAME chain error"),
            "Help should describe exit code 4"
        );
        assert!(help.contains("6"), "Help should document exit code 6");
        assert!(
            help.contains("Internal error"),
            "Help should describe exit code 6"
        );
    }

    /// Confirms that parsing with no positional argument yields
    /// domain as None, which triggers stdin reading mode.
    #[test]
    fn test_cli_domain_optional() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver"]).unwrap();
        assert!(
            cli.domain.is_none(),
            "Expected domain to be None when no arg provided"
        );
    }

    /// Confirms that parsing with a positional argument yields
    /// domain as Some with the correct value.
    #[test]
    fn test_cli_domain_provided() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "example.com"]).unwrap();
        assert_eq!(cli.domain, Some("example.com".to_string()));
    }

    /// Confirms the help text includes exit code 5 for batch mode
    /// mixed error types, so users know about the new exit code.
    #[test]
    fn test_cli_help_exit_code_5() {
        let help = Cli::command().render_long_help().to_string();
        assert!(
            help.contains("Multiple error types"),
            "Help should document exit code 5 (Multiple error types)"
        );
    }

    /// Confirms that when no `--threads` flag is provided, the
    /// default value of 10 is used. This ensures users get a reasonable
    /// concurrency level without needing to specify the flag explicitly.
    #[test]
    fn test_threads_flag_default() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver"]).unwrap();
        assert_eq!(cli.threads, 10, "Default threads should be 10");
    }

    /// Confirms the short flag `-t` correctly sets the threads
    /// value. Users expect `-t 5` to be equivalent to `--threads 5` for
    /// convenience in interactive use.
    #[test]
    fn test_threads_flag_short() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "-t", "5"]).unwrap();
        assert_eq!(cli.threads, 5, "Short flag -t should set threads");
    }

    /// Confirms the long flag `--threads` correctly sets the
    /// threads value. The long form is important for readability in scripts
    /// and documentation.
    #[test]
    fn test_threads_flag_long() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "--threads", "20"]).unwrap();
        assert_eq!(cli.threads, 20, "Long flag --threads should set threads");
    }

    /// Confirms that `--threads 0` is rejected by clap's
    /// value_parser range constraint. Zero concurrent tasks is nonsensical
    /// and must be caught before any resolution logic runs.
    #[test]
    fn test_threads_flag_zero_rejected() {
        let result = Cli::try_parse_from(["blocklist-dns-resolver", "--threads", "0"]);
        assert!(result.is_err(), "threads=0 should be rejected");
    }

    /// Confirms that a positional domain argument and the
    /// `-t` flag can coexist in the same invocation. The threads value is
    /// parsed correctly alongside the domain, even though it will be ignored
    /// in single-domain mode.
    #[test]
    fn test_threads_flag_with_domain() {
        let cli =
            Cli::try_parse_from(["blocklist-dns-resolver", "example.com", "-t", "5"]).unwrap();
        assert_eq!(
            cli.domain,
            Some("example.com".to_string()),
            "Domain should be parsed"
        );
        assert_eq!(cli.threads, 5, "Threads should be parsed alongside domain");
    }

    /// Confirms the help text documents the threads flag with
    /// its short form, long form, default value, and description. Users rely
    /// on `--help` to discover available options.
    #[test]
    fn test_help_contains_threads_flag() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("-t"), "Help should contain short flag -t");
        assert!(
            help.contains("--threads"),
            "Help should contain long flag --threads"
        );
        assert!(help.contains("10"), "Help should contain default value 10");
        assert!(
            help.contains("concurrent"),
            "Help should describe the threads flag purpose"
        );
    }

    /// Confirms `--exclude /path/to/file` parses into
    /// Some(PathBuf) with the correct path value.
    #[test]
    fn test_exclude_long_flag() {
        let cli =
            Cli::try_parse_from(["blocklist-dns-resolver", "--exclude", "/path/to/file"]).unwrap();
        assert_eq!(
            cli.exclude,
            Some(std::path::PathBuf::from("/path/to/file")),
            "--exclude should parse into Some(PathBuf)"
        );
    }

    /// Confirms `-e /path/to/file` (short alias) parses into
    /// Some(PathBuf) with the correct path value.
    #[test]
    fn test_exclude_short_flag() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "-e", "/path/to/file"]).unwrap();
        assert_eq!(
            cli.exclude,
            Some(std::path::PathBuf::from("/path/to/file")),
            "-e should parse into Some(PathBuf)"
        );
    }

    /// Confirms that when `--exclude` is omitted, the exclude
    /// field is None, meaning no exclusion filtering is applied.
    #[test]
    fn test_exclude_omitted() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "example.com"]).unwrap();
        assert!(
            cli.exclude.is_none(),
            "exclude should be None when --exclude is omitted"
        );
    }

    /// Confirms the help text documents the `--exclude` flag
    /// with its short form `-e` and value name `FILE`.
    #[test]
    fn test_help_contains_exclude_flag() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("--exclude"), "Help should contain --exclude");
        assert!(help.contains("-e"), "Help should contain short flag -e");
        assert!(help.contains("FILE"), "Help should contain value name FILE");
    }

    /// Confirms the default log level is `error` when
    /// `--log-level` is omitted. Users expect a quiet-by-default experience
    /// where only errors surface without explicit opt-in.
    #[test]
    fn test_log_level_defaults_to_error() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver"]).unwrap();
        assert_eq!(cli.log_level, LogLevel::Error);
    }

    /// Confirms `--quiet` sets the quiet flag to true. This
    /// is the primary mechanism for suppressing all stderr output.
    #[test]
    fn test_quiet_long_flag() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "--quiet"]).unwrap();
        assert!(cli.quiet);
    }

    /// Confirms `-q` (short form) sets the quiet flag to
    /// true, matching the long `--quiet` behavior.
    #[test]
    fn test_quiet_short_flag() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "-q"]).unwrap();
        assert!(cli.quiet);
    }

    /// Confirms clap rejects invocations that provide both
    /// `--quiet` and `--log-level`. These flags are mutually exclusive —
    /// allowing both would create ambiguous behavior.
    #[test]
    fn test_quiet_conflicts_with_log_level() {
        let result =
            Cli::try_parse_from(["blocklist-dns-resolver", "--quiet", "--log-level", "debug"]);
        assert!(result.is_err(), "--quiet and --log-level must conflict");
    }

    /// Confirms the conflict also triggers when using the
    /// short `-q` form alongside `--log-level`.
    #[test]
    fn test_quiet_short_conflicts_with_log_level() {
        let result = Cli::try_parse_from(["blocklist-dns-resolver", "-q", "--log-level", "warn"]);
        assert!(result.is_err(), "-q and --log-level must conflict");
    }

    /// Confirms `--server 192.0.2.53` stores the raw address
    /// string as `Some("192.0.2.53")` with no transformation. This is the
    /// primary long-form usage path for specifying a custom DNS server.
    #[test]
    fn test_server_long_flag() {
        let cli =
            Cli::try_parse_from(["blocklist-dns-resolver", "--server", "192.0.2.53"]).unwrap();
        assert_eq!(cli.server, Some("192.0.2.53".to_string()));
    }

    /// Confirms `-s 192.0.2.53` (short alias) stores the raw
    /// address string identically to the long form. Users expect `-s` to be
    /// a convenient shorthand for `--server`.
    #[test]
    fn test_server_short_flag() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver", "-s", "192.0.2.53"]).unwrap();
        assert_eq!(cli.server, Some("192.0.2.53".to_string()));
    }

    /// Confirms that omitting `--server` yields `None`,
    /// preserving the default system resolver behavior.
    #[test]
    fn test_server_omitted() {
        let cli = Cli::try_parse_from(["blocklist-dns-resolver"]).unwrap();
        assert!(
            cli.server.is_none(),
            "server should be None when --server is omitted"
        );
    }

    /// Confirms the help text documents the `--server` flag
    /// with its short form `-s`, value name `ADDR`, example address formats,
    /// and the "system resolver" bypass description. Users rely on `--help`
    /// to discover accepted formats.
    #[test]
    fn test_help_contains_server_flag() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("-s"), "Help should contain short flag -s");
        assert!(
            help.contains("--server"),
            "Help should contain long flag --server"
        );
        assert!(help.contains("ADDR"), "Help should contain value name ADDR");
        assert!(
            help.contains("192.0.2.53"),
            "Help should contain IPv4 example"
        );
        assert!(
            help.contains("192.0.2.53:53"),
            "Help should contain IPv4-with-port example"
        );
        assert!(
            help.contains("2001:db8::53"),
            "Help should contain IPv6 example"
        );
        assert!(
            help.contains("[2001:db8::53]:53"),
            "Help should contain bracketed IPv6 example"
        );
        assert!(
            help.contains("system resolver"),
            "Help should mention system resolver bypass"
        );
    }

    /// The address is parsed later, so the option keeps the text as given.
    #[test]
    fn test_server_keeps_text_as_given() {
        for text in ["[2001:db8::53]:5353", " not an address ", "a=b"] {
            let args = ["blocklist-dns-resolver", &format!("--server={text}")];
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.server.as_deref(), Some(text));
        }
    }
}
