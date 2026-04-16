# blocklist-dns-resolver

This is a weekend experiment with [spec driven](https://en.wikipedia.org/wiki/Spec-driven_development) AI code generation. I used [Kiro](https://kiro.dev/) and [Claude AI](https://claude.ai/) to generate all code here. Very few lines where manually written.

I'm using this tool to block DoH and high fraud risk hosts in an [OpnSense](https://opnsense.org) firewall.

All contents below this line was AI generated, don't judge me, I needed an excuse to experiment with spec driven development.

A CLI tool that resolves DNS A and AAAA records for a list of domain names and
outputs the results as IP address entries suitable for use as a firewall
blocklist.

```
1.2.3.4                   # dns.example.com
2606:4700:4700::1111      # cloudflare-dns.com
```

## Use case

Threat intelligence feeds and curated blocklists publish domains associated with
unwanted services — DNS-over-HTTPS providers, malware C2 servers, trackers, and
so on. Firewalls, however, block by IP address. This tool bridges that gap: feed
it a list of domain names and it produces a list of IPs you can load directly
into a firewall alias or ACL.

Many blocklist providers also publish pre-resolved IP lists. This tool is still
useful in three situations:

**You need IP exclusions.** Pre-resolved lists are static, with no way to
say "include everything except IPs belonging to this CDN." This tool's exclusion
list supports bare IPs, CIDR ranges, domain names, and wildcard domain patterns.
Excluded IPs are commented out rather than dropped, keeping the output auditable.

**You want to resolve more frequently than the provider allows.** Blocklist
providers sometimes rate-limit downloads of their lists to once or a few
times per day. By working from the domain list, which changes less often,
you can re-resolve locally on any schedule you choose, catching IP changes as
quickly as your DNS TTLs allow.

**Your list source only publishes domains.** Not all providers offer a
pre-resolved variant. If your feed of choice ships domain names only, this tool
is the missing step between the feed and your firewall.

## Building

Requires the [Rust toolchain](https://rustup.rs/).

```sh
cargo build --release
cp target/release/blocklist-dns-resolver /usr/local/bin/blocklist-dns-resolver
```

## Usage

**Resolve a single domain:**

```sh
blocklist-dns-resolver example.com
```

**Resolve a list of domains from stdin:**

```sh
cat domains.txt | blocklist-dns-resolver
```

**With options:**

```sh
cat domains.txt | blocklist-dns-resolver --threads 50 --exclude exclusions.txt --log-level info
```

**With a custom upstream DNS server:**

```sh
cat domains.txt | blocklist-dns-resolver --server <dns-server> --exclude exclusions.txt
```

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--threads` / `-t` | `10` | Number of domains resolved concurrently |
| `--exclude` / `-e` | — | Path to an exclusion list file (see below) |
| `--log-level` | `error` | Verbosity of diagnostic output: `error`, `warn`, `info`, `debug`, `trace`, `none` |
| `--server` / `-s` | system resolver | Upstream DNS server, bypassing the system resolver. Accepts an IP with optional port (default 53): `<ipv4>`, `<ipv4>:<port>`, `<ipv6>`, `[<ipv6>]:<port>` |
| `--quiet` / `-q` | — | Suppress all stderr output including the summary (alias for `--log-level none`) |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Invalid domain name |
| `2` | Network error (timeout, connection refused) |
| `3` | DNS server error (SERVFAIL, NXDOMAIN) |
| `4` | CNAME chain error (cycle or depth exceeded) |
| `5` | Multiple error types (batch mode) |
| `6` | Internal error |

## Running behind a DNS filter

If your system resolver is a filtering DNS service such as Pi-hole, AdGuard Home, or a similar ad/malware blocker, this tool may produce incomplete or incorrect results. Filtering resolvers deliberately block resolution of domains associated with ads, trackers, and other unwanted services, which is precisely the category of domains this tool is designed to resolve. When a domain is intercepted by a filter, the correct IP address may not be returned, leading to gaps or inaccurate entries in your blocklist. To avoid this, use `--server` to point the tool at an unfiltered upstream resolver for the duration of the run:

```sh
cat domains.txt | blocklist-dns-resolver --server <public-dns-server> --exclude exclusions.txt
```

This directs all DNS queries to the specified server, bypassing your system resolver entirely, while your normal filtering configuration remains unaffected.

## IP and CIDR passthrough

In batch mode (stdin), the tool accepts bare IP addresses and CIDR ranges
alongside domain names. These entries bypass DNS resolution entirely, checked against the exclusion list and emitted in the standard output format.

```sh
printf "dns.example.com\n192.0.2.1\n10.0.0.0/8\n" | blocklist-dns-resolver --exclude exclusions.txt
```

Output (order may vary):

```
93.184.216.34             # dns.example.com
192.0.2.1                 # 192.0.2.1
# 10.0.0.0/8             - excluded: 10.0.0.0/8 (10.0.0.0/8) [local network]
```

Passthrough entries:

- Are never sent to the DNS resolver
- Are checked against the exclusion list using the same CIDR matching as
  resolved IPs
- Appear in the output with themselves as the source annotation

### CIDR exclusion behavior

When a CIDR range in the input overlaps with a CIDR entry in the exclusion list,
the entire input CIDR is excluded. Two valid CIDRs overlap if and only if one
fully contains the other (power-of-2 alignment prevents partial intersection).
This means both cases trigger exclusion:

- Exclusion is a superset of the input (e.g. exclusion `10.0.0.0/8`, input
  `10.1.0.0/16`)
- Exclusion is a subset of the input (e.g. exclusion `192.168.1.0/24`, input
  `192.168.0.0/16`)

This is intentionally conservative: it is better to over-exclude than to push a
CIDR to the firewall that contains IPs the user explicitly protected.

Bare IP passthrough entries use the existing single-IP exclusion check
(`find_cidr_match`), identical to how resolved IPs are checked.

Passthrough entries are not deduplicated against resolved IPs. If a bare IP
`1.2.3.4` appears in the input and a domain also resolves to `1.2.3.4`, both
produce their own output line. Each passthrough entry is emitted independently
of the resolved results.

> **Note:** Passthrough classification applies only to stdin batch mode. The
> single positional argument (`blocklist-dns-resolver example.com`) is always treated as a
> domain name.

## Input deduplication

In batch mode, duplicate entries are automatically removed before resolution.
When multiple blocklist sources are concatenated, the same domain, IP, or CIDR
may appear more than once. The tool collapses these into a single entry so that
each domain is resolved only once and each passthrough entry appears only once in
the output.

Domain deduplication is case-insensitive: `Example.COM` and `example.com` are
treated as the same entry. Domains are lowercased using ASCII rules only (no
Unicode or punycode normalization). IP addresses and CIDR ranges are
deduplicated by their parsed value.

```
# These four input lines produce two entries:
dns.example.com
DNS.Example.COM
192.0.2.1
192.0.2.1
```

Output order in batch mode is non-deterministic. Domains are resolved
concurrently, so the order of results has never been guaranteed. With
deduplication the input set itself is also unordered: there is no
first-occurrence guarantee among duplicates.

## Output format

Each resolved IP is printed on its own line to stdout, padded for alignment,
with the source domain as a comment:

```
192.0.2.1                 # dns.example.com
192.0.2.2                 # dns.example.com
2001:db8::1               # dns.example.com
```

When multiple domains resolve to the same IP, the output is collapsed into a
single line with all domain names comma-separated in the comment:

```
104.16.132.229                          # cdn.example.com, cdn.example.org
```

Excluded IPs that appear across multiple domains are similarly collapsed:

```
# 104.21.0.0 - excluded: 104.21.0.0/16 (cdn.example.com, cdn.example.org)
```

Stderr is reserved for diagnostic output and never mixed into stdout, so the
output is safe to pipe or redirect directly to a file.

## Exclusion list

Use an exclusion list to prevent specific IPs from appearing in the output.
Common reasons to exclude an address:

- A blocklist domain resolves to a CDN or shared hosting provider whose IPs
  also serve legitimate traffic you don't want to block.
- Your local network address space (RFC 1918 ranges such as `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`) in case any private addresses appear in
  a threat feed, accidentally blocking them would disrupt local connectivity.

Pass the file with `--exclude`:

```sh
cat domains.txt | blocklist-dns-resolver --exclude exclusions.txt
```

Excluded IPs are not dropped silently. They appear in the output as commented
lines so the blocklist remains auditable:

```
# 104.21.0.0              - excluded: 104.21.0.0/16 (cdn.example.com) [shared CDN]
```

### Exclusion list format

The file supports four entry types. Blank lines and `#` comments are ignored.
Inline comments (` # text`) are carried through to the output.

**Bare IP** — excludes exactly this address:
```
192.0.2.42
```

**CIDR range** — excludes all addresses in the range:
```
10.0.0.0/8                # local network
192.168.0.0/16            # local network
```

**Domain name** — resolved at startup; each resolved IP is added as an
exclusion:
```
cdn.example.com           # shared CDN, do not block
```

**Wildcard pattern** — excludes all IPs resolved for any domain matching the
pattern:
```
*.example.net             # shared hosting provider
```

Entries are evaluated in file order; the first match wins.

## Logging and summary

By default only errors are printed to stderr. Set `--log-level` to see more:

```sh
# Show progress and pipeline steps during a large batch run
cat domains.txt | blocklist-dns-resolver --log-level info

# Show retry attempts and per-task debug detail
cat domains.txt | blocklist-dns-resolver --log-level debug

# Suppress all output including the summary
cat domains.txt | blocklist-dns-resolver --quiet > blocklist.txt
```

After every run (unless `--quiet` is set), a summary is printed to stderr:

```
Resolved:  3847 domains, 9203 IPs
Dedup:     312 input entries removed, 87 duplicate IPs collapsed
Excluded:  142 IPs (3 domains, 2 CIDR)
Passthrough: 5 IPs, 2 CIDRs
Failed:    47 input domains (39 DNS server, 8 network)
Time:      34.2s
```


## Building a blocklist with a shell script

The repository includes [`build-doh-blocklist.sh`](build-doh-blocklist.sh), a
sample script that downloads domain lists from two public DNS-over-HTTPS
server blocklists, resolves them to IPs, and writes a blocklist file. It is
designed for unattended cron execution:

- All diagnostics are logged to syslog under the `dns-blocklist` tag
- Temporary files are cleaned up via trap handlers on any exit path
- Download and resolver failures abort the run immediately
- The output file is replaced atomically so the firewall never sees a partial write
- No stdout output on success; stderr output only on errors

Before running the script, open it and edit the configuration variables at the
top to match your system:

| Variable | Description |
|----------|-------------|
| `RESOLVER` | Path to the `blocklist-dns-resolver` binary |
| `EXCLUDE_LIST` | Path to the IP/domain exclusion list file |
| `OUTPUT` | Path to the output blocklist file loaded by the firewall |
| `SOURCES` | Upstream domain list URLs (one per line in a quoted string) |

**Sample exclusion list** (`/etc/dns-blocklist/exclusions.txt`):

```
# Local network address space — exclude to avoid accidentally blocking
# internal hosts if they appear in a threat feed
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16

# Shared CDN — resolves at startup and excludes all returned IPs
cdn.example.com           # do not block, used by legitimate services

# Shared hosting provider — excludes all domains on this provider
*.example.net
```

### Running on a schedule

Add the script to cron to keep the blocklist current. The example below runs
every six hours. No output redirection is needed because the script logs all
diagnostics to syslog internally and produces no stdout output on success:

```
0 */6 * * * /etc/dns-blocklist/build-doh-blocklist.sh
```

All diagnostic messages are logged to syslog under the `dns-blocklist` tag.
You can view them with:

```sh
journalctl -t dns-blocklist
```

Or on systems using traditional syslog, grep for the tag in `/var/log/syslog`
or `/var/log/messages`.

After the blocklist file is updated, configure your firewall to reload it. On
OPNsense this can be done by calling the alias reload API endpoint from the same
script, or by using the built-in cron integration under
**System → Settings → Cron**.
