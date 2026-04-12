use std::io::Write;
use std::process::{Command, Stdio};

use tempfile::NamedTempFile;

/// Validates: Requirements 1.1, 6.5
/// Justification: Confirms that invoking the binary with a valid, well-known
/// domain exits with code 0 and produces non-empty stdout. This end-to-end
/// check ensures the full pipeline — argument parsing, DNS resolution, and
/// output formatting — works together for the success path. Without this test,
/// a wiring mistake in main could silently break the happy path.
#[test]
fn test_valid_domain_exit_code_0() {
    let output = Command::new("cargo")
        .args(["run", "--quiet", "--", "example.com"])
        .output()
        .expect("failed to execute binary");

    assert!(
        output.status.success(),
        "Expected exit code 0 for valid domain, got {:?}.\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.trim().is_empty(),
        "Expected non-empty stdout for a valid domain resolution"
    );
}

/// Validates: Requirements 6.1
/// Justification: Confirms that a domain with illegal characters (the `!` in
/// "bad!domain") is rejected before any DNS query is attempted, producing exit
/// code 1 and an "Error: " prefixed message on stderr. This guards against
/// regressions in domain validation that could let malformed input reach the
/// network layer.
#[test]
fn test_invalid_domain_exit_code_1() {
    let output = Command::new("cargo")
        .args(["run", "--quiet", "--", "--log-level", "warn", "bad!domain"])
        .output()
        .expect("failed to execute binary");

    let code = output.status.code().expect("process terminated by signal");
    assert_eq!(
        code, 1,
        "Expected exit code 1 for invalid domain, got {}",
        code
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Error: "),
        "Expected stderr to contain 'Error: ', got: {}",
        stderr
    );
}

/// Validates: Requirements 1.1, 5.1, 6.5
/// Justification: Verifies that the CLI output for a valid domain follows the
/// `<ip> # <domain>` format specified in the design. Checking for "# example.com"
/// in stdout ensures the formatter is correctly appending the queried domain as
/// a comment on each output line. Without this test, the output format contract
/// could break without detection.
#[test]
fn test_cli_with_valid_domain() {
    let output = Command::new("cargo")
        .args(["run", "--quiet", "--", "example.com"])
        .output()
        .expect("failed to execute binary");

    assert!(
        output.status.success(),
        "Expected exit code 0, got {:?}.\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("# example.com"),
        "Expected stdout to contain '# example.com', got: {}",
        stdout
    );
}

/// Validates: Requirements 1.1, 5.1, 5.2
/// Justification: Confirms that piping a list of domain names via stdin causes
/// the CLI to resolve each domain sequentially and produce output containing
/// the `# <domain>` comment marker for every entry. This end-to-end check
/// ensures the stdin reading, parsing, batch resolution, and formatting
/// pipeline works together for the happy path.
#[test]
fn test_stdin_batch_resolution() {
    let mut child = Command::new("cargo")
        .args(["run", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin
        .write_all(b"example.com\ngoogle.com\n")
        .expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("# example.com"),
        "Expected stdout to contain '# example.com', got: {}",
        stdout
    );
    assert!(
        stdout.contains("# google.com"),
        "Expected stdout to contain '# google.com', got: {}",
        stdout
    );
    assert!(
        output.status.success(),
        "Expected exit code 0 for valid domains, got {:?}.\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Validates: Requirement 1.2
/// Justification: Confirms that when a positional domain argument is provided
/// alongside piped stdin input, the CLI resolves only the positional argument
/// and ignores stdin entirely. This ensures the single-domain path takes
/// precedence over stdin mode, preventing accidental batch resolution when
/// a domain is explicitly specified.
#[test]
fn test_stdin_with_positional_arg() {
    let mut child = Command::new("cargo")
        .args(["run", "--quiet", "--", "example.com"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin
        .write_all(b"google.com\n")
        .expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("# example.com"),
        "Expected stdout to contain '# example.com', got: {}",
        stdout
    );
    assert!(
        !stdout.contains("# google.com"),
        "Expected stdout NOT to contain '# google.com' (stdin should be ignored), got: {}",
        stdout
    );
}

/// Validates: Requirements 5.3, 5.4
/// Justification: Confirms that when a mix of valid and invalid domains is
/// piped via stdin, the CLI prints error messages to stderr for invalid
/// domains and continues resolving the remaining valid domains without
/// aborting. This ensures batch mode is resilient to individual failures.
#[test]
fn test_stdin_invalid_domain_continues() {
    let mut child = Command::new("cargo")
        .args(["run", "--quiet", "--", "--log-level", "warn"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin
        .write_all(b"example.com\nbad!domain\ngoogle.com\n")
        .expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Error:"),
        "Expected stderr to contain 'Error:' for bad!domain, got: {}",
        stderr
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("# example.com"),
        "Expected stdout to contain '# example.com', got: {}",
        stdout
    );
    assert!(
        stdout.contains("# google.com"),
        "Expected stdout to contain '# google.com' (processing should continue past invalid domain), got: {}",
        stdout
    );
}

/// Validates: Requirement 6.3
/// Justification: Confirms that when batch resolution encounters failures
/// spanning multiple error types, the CLI exits with code 5 (Multiple error
/// types). "bad!domain" triggers exit code 1 (invalid domain validation) and
/// a non-existent but syntactically valid domain triggers exit code 3
/// (NXDOMAIN from DNS server). Together they produce exit code 5.
#[test]
fn test_stdin_exit_code_5() {
    let mut child = Command::new("cargo")
        .args(["run", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin
        .write_all(b"bad!domain\nthisdomain-definitely-does-not-exist-xyz123.com\n")
        .expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let code = output.status.code().expect("process terminated by signal");
    assert_eq!(
        code, 5,
        "Expected exit code 5 (multiple error types), got {}.\nstderr: {}",
        code,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Validates: Requirements 2.1, 3.1
/// Justification: Confirms that piping valid domains with the `-t 3` flag
/// resolves all domains concurrently and exits with code 0. This verifies
/// that the concurrent batch resolver processes every domain successfully
/// when no errors occur, and that the `--threads` flag is correctly wired
/// into the batch resolution path.
#[test]
fn test_concurrent_batch_all_succeed() {
    let mut child = Command::new("cargo")
        .args(["run", "--quiet", "--", "-t", "3"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin
        .write_all(b"example.com\ngoogle.com\n")
        .expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("# example.com"),
        "Expected stdout to contain '# example.com', got: {}",
        stdout
    );
    assert!(
        stdout.contains("# google.com"),
        "Expected stdout to contain '# google.com', got: {}",
        stdout
    );
    assert!(
        output.status.success(),
        "Expected exit code 0 for valid domains with -t 3, got {:?}.\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Validates: Requirements 2.5, 3.3
/// Justification: Confirms that when a mix of valid and invalid domains is
/// piped via stdin, the CLI exits with code 5 (multiple error types). The
/// input includes `bad!domain` (exit code 1, invalid domain) and
/// `thisdomain-definitely-does-not-exist-xyz123.com` (exit code 3, NXDOMAIN),
/// which together produce exit code 5. This verifies that concurrent
/// resolution correctly aggregates distinct error types.
#[test]
fn test_concurrent_batch_mixed_errors() {
    let mut child = Command::new("cargo")
        .args(["run", "--quiet", "--", "-t", "3"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin
        .write_all(b"bad!domain\nthisdomain-definitely-does-not-exist-xyz123.com\n")
        .expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let code = output.status.code().expect("process terminated by signal");
    assert_eq!(
        code, 5,
        "Expected exit code 5 (multiple error types), got {}.\nstderr: {}",
        code,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Validates: Requirement 3.2
/// Justification: Confirms that when all piped domains fail with the same
/// error type (invalid domain, exit code 1), the CLI exits with that single
/// error code rather than code 5. Using only `bad!domain`-style entries
/// ensures all failures are invalid domain errors (code 1). This verifies
/// that the exit code aggregation correctly returns the uniform error code
/// in concurrent mode.
#[test]
fn test_concurrent_batch_single_error_type() {
    let mut child = Command::new("cargo")
        .args(["run", "--quiet", "--", "-t", "3"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin
        .write_all(b"bad!domain\nalso!bad\ninvalid!name\n")
        .expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let code = output.status.code().expect("process terminated by signal");
    assert_eq!(
        code, 1,
        "Expected exit code 1 (all failures are invalid domain), got {}.\nstderr: {}",
        code,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Validates: Requirement 1.5
/// Justification: Confirms that when a positional domain argument is provided
/// alongside the `-t` flag, the CLI ignores the threads flag and resolves
/// only the single positional domain. This ensures the single-domain path
/// takes precedence over concurrent batch mode, preserving existing behavior
/// regardless of the threads flag value.
#[test]
fn test_threads_flag_ignored_with_positional() {
    let output = Command::new("cargo")
        .args(["run", "--quiet", "--", "-t", "5", "example.com"])
        .output()
        .expect("failed to execute binary");

    assert!(
        output.status.success(),
        "Expected exit code 0 for single positional domain with -t 5, got {:?}.\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("# example.com"),
        "Expected stdout to contain '# example.com', got: {}",
        stdout
    );
}

/// Validates: Requirements 5.1, 5.2, 5.3, 5.4
/// Justification: Confirms that stdin parsing correctly filters comment lines,
/// blank lines, and inline comments when used with concurrent resolution.
/// The input includes full comment lines (`# comment`), blank lines, and
/// inline comments (`domain # inline comment`). Only the actual domain
/// portions should be resolved. This verifies that the existing stdin parsing
/// behavior is preserved in the concurrent resolution path.
#[test]
fn test_stdin_parsing_preserved() {
    let mut child = Command::new("cargo")
        .args(["run", "--quiet", "--", "-t", "3"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin
        .write_all(b"# this is a comment\n\nexample.com # inline comment\n   \n# another comment\ngoogle.com\n")
        .expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("# example.com"),
        "Expected stdout to contain '# example.com', got: {}",
        stdout
    );
    assert!(
        stdout.contains("# google.com"),
        "Expected stdout to contain '# google.com', got: {}",
        stdout
    );
    assert!(
        output.status.success(),
        "Expected exit code 0 for valid domains after comment filtering, got {:?}.\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Validates: Requirements 2.1, 2.4, 3.1, 3.2, 4.1, 4.3, 4.5
/// Justification: Confirms that mixed stdin input containing domains, bare IPs,
/// and CIDR ranges is processed correctly alongside an exclusion file. Non-excluded
/// passthrough entries use the normal padded format, excluded passthrough entries
/// use the commented exclusion format, and domain resolution output appears
/// alongside passthrough output.
#[test]
fn test_mixed_stdin_passthrough_with_exclusions() {
    // Create a temporary exclusion file with a CIDR entry that will match
    // some of our passthrough inputs.
    let mut exclusion_file = NamedTempFile::new().expect("failed to create temp file");
    writeln!(exclusion_file, "10.0.0.0/8 # private range").expect("failed to write exclusion file");
    exclusion_file.flush().expect("failed to flush exclusion file");

    let exclusion_path = exclusion_file.path().to_str().unwrap().to_string();

    // Stdin input:
    // - dns.google           → domain (will resolve)
    // - 203.0.113.50         → bare IP, NOT excluded
    // - 10.1.2.3             → bare IP, IS excluded (falls within 10.0.0.0/8)
    // - 192.168.0.0/16       → CIDR, NOT excluded
    // - 10.5.0.0/16          → CIDR, IS excluded (overlaps with 10.0.0.0/8)
    let input = "dns.google\n203.0.113.50\n10.1.2.3\n192.168.0.0/16\n10.5.0.0/16\n";

    let mut child = Command::new("cargo")
        .args(["run", "--quiet", "--", "--exclude", &exclusion_path])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn process");

    let stdin = child.stdin.as_mut().expect("failed to open stdin");
    stdin.write_all(input.as_bytes()).expect("failed to write to stdin");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("failed to wait on child");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "Expected exit code 0, got {:?}.\nstderr: {stderr}",
        output.status.code(),
    );

    // Domain resolution output should be present.
    assert!(
        stdout.contains("# dns.google"),
        "Expected stdout to contain '# dns.google' (resolved domain), got:\n{stdout}",
    );

    // Non-excluded bare IP: normal passthrough format (padded to 39 chars + " # " + ip).
    // 203.0.113.50 is 12 chars, so it gets padded to 39.
    let expected_normal_ip = format!("{:<39} # 203.0.113.50", "203.0.113.50");
    assert!(
        stdout.contains(&expected_normal_ip),
        "Expected non-excluded IP in normal format:\n  '{expected_normal_ip}'\nGot stdout:\n{stdout}",
    );

    // Excluded bare IP: commented exclusion format.
    assert!(
        stdout.contains("# 10.1.2.3 - excluded: 10.0.0.0/8 (10.1.2.3) [private range]"),
        "Expected excluded IP in commented format, got stdout:\n{stdout}",
    );

    // Non-excluded CIDR: normal passthrough format.
    let expected_normal_cidr = format!("{:<39} # 192.168.0.0/16", "192.168.0.0/16");
    assert!(
        stdout.contains(&expected_normal_cidr),
        "Expected non-excluded CIDR in normal format:\n  '{expected_normal_cidr}'\nGot stdout:\n{stdout}",
    );

    // Excluded CIDR: commented exclusion format (overlaps with 10.0.0.0/8).
    assert!(
        stdout.contains("# 10.5.0.0/16 - excluded: 10.0.0.0/8 (10.5.0.0/16) [private range]"),
        "Expected excluded CIDR in commented format, got stdout:\n{stdout}",
    );
}
