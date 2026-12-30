# blocklist-dns-resolver

A CLI tool that resolves a list of domain names to IPv4 and IPv6 addresses, for use as a firewall blocklist. The list can also contain IP addresses and networks.

```
192.0.2.1                               # www.example.com
2001:db8::1                             # ads.example.net
```

## Use case

Many blocklists publish domain names, while firewalls block by IP address. This tool converts one into the other.

Some providers also publish lists that are already resolved. Resolving the domains yourself is useful when:

- **You need exclusions.** You can keep specific IPs, networks or domains out of the blocklist.
- **You need more frequent updates.** You can resolve the domains as often as you want, without downloading the list again.
- **The provider only publishes domain names.**

See [How a blocklist is built](docs/pipeline.md) for how it works.

## Installing

To use the Docker image, see [Running with Docker](#running-with-docker).

To build from source, install the [Rust toolchain](https://rustup.rs/) and run:

```sh
cargo build --release
sudo cp target/release/blocklist-dns-resolver /usr/local/bin/
```

## Usage

Resolve a single domain:

```sh
blocklist-dns-resolver example.com
```

Resolve a list and save the result:

```sh
blocklist-dns-resolver < domains.txt > blocklist.txt
```

Use an exclusion list and a specific DNS server:

```sh
blocklist-dns-resolver --exclude exclusions.txt --server <dns-server> < domains.txt > blocklist.txt
```

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--threads` / `-t` | `10` | How many domains to resolve at the same time |
| `--exclude` / `-e` | none | Path to an [exclusion list](#exclusion-list) |
| `--server` / `-s` | system resolver | DNS server used to resolve the names: an IP address with an optional port, such as `192.0.2.53`, `192.0.2.53:5353` or `[2001:db8::53]:5353` |
| `--log-level` | `error` | Amount of detail in the log: `none`, `error`, `warn`, `info`, `debug`, `trace` |
| `--quiet` / `-q` | off | Show no log messages and no summary |
| `--version` / `-V` | | Show the version |

There are more options for [domains whose addresses change](#changing-addresses).

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Invalid domain name, or a problem with the [exclusion list](#exclusion-list) |
| `2` | Network error, such as a timeout |
| `3` | DNS server error, such as a domain that does not exist |
| `4` | CNAME chain error (a loop, or too many levels) |
| `5` | More than one type of error |
| `6` | Internal error |

When resolving a list, domains that fail do not stop the others. The results are still printed, and the exit code reports the failure. If only the IPv4 or only the IPv6 lookup of a domain fails, the addresses that were found are used. Use `--log-level warn` to see which domains were affected.

## Running behind a DNS filter

If your system resolver blocks ads, trackers or malware, for example Pi-hole or AdGuard Home, it may also block the domains you are trying to resolve. The blocklist will then be incomplete or contain wrong addresses. Use `--server` to choose a DNS server that does not filter:

```sh
blocklist-dns-resolver --server <dns-server> < domains.txt
```

## Input format

List one entry per line. Blank lines and `#` comments are ignored, and duplicates are removed. Upper and lower case are treated the same, and so is a dot at the end of a domain name. Each entry can be a domain name, an IP address or a network:

```
www.example.com
192.0.2.1
198.51.100.0/24           # comment
```

IP addresses and networks are copied to the output without being resolved, unless they are excluded.

## Output format

The blocklist is printed to stdout, sorted by address, one IP address or network per line, followed by the domains it came from. An entry that was listed directly shows the entry itself:

```
192.0.2.1                               # www.example.com
192.0.2.7                               # cdn.example.com, cdn.example.org, 192.0.2.7
198.51.100.0/24                         # 198.51.100.0/24
```

Addresses and networks inside another network in the blocklist are commented out, because that network already blocks them:

```
# 198.51.100.2 - covered by 198.51.100.0/24 (www.example.com)
```

Excluded entries are commented out too, as described [below](#exclusion-list). The log and the summary are printed to stderr, so they do not end up in the blocklist file.

## Exclusion list

Use an exclusion list to keep addresses out of the blocklist, such as:

- Your local network, in case a blocklist contains private addresses.
- CDNs and shared hosting providers, where blocking one IP can also block unrelated sites.

```sh
blocklist-dns-resolver --exclude exclusions.txt < domains.txt
```

Excluded addresses are commented out in the output, with the entry that excluded them:

```
# 198.51.100.3 - excluded: 198.51.100.0/24 (cdn.example.com) [shared CDN]
```

### Exclusion list format

List one entry per line. Comments after an entry are shown in the output.

```
192.0.2.42
10.0.0.0/8                # local network
cdn.example.com           # shared CDN
*.example.net             # shared hosting provider
```

| Entry | What it excludes |
|-------|------------------|
| IP address | That address |
| Network | All addresses in the network |
| Domain name | The addresses the domain resolves to |
| Wildcard | The addresses of any domain in your input that matches, including `example.net` itself |

An excluded address is kept out of the blocklist even if other domains or lists also contain it. When several entries match, the output shows the closest one.

A wildcard only works for domains that appear in your input, because DNS cannot list all the names under a domain. To always protect a specific domain, add its full name.

If a domain name in the exclusion list cannot be resolved, or if only its IPv4 or only its IPv6 lookup fails, the tool stops without printing a blocklist. This prevents it from blocking an address you want to keep reachable. A domain that simply has no IPv6 address is fine.

If a network in your input contains an excluded address or network, it is split into smaller networks that block the rest of it. For example, excluding `192.0.2.1` from `192.0.2.0/30` gives:

```
192.0.2.0                               # 192.0.2.0/30
# 192.0.2.1 - excluded: 192.0.2.1 (192.0.2.0/30)
192.0.2.2/31                            # 192.0.2.0/30
```

## Changing addresses

Some domains, often on CDNs, return only a few of their addresses in each DNS answer, and different ones each time. A single lookup misses the others, so an address you excluded could still be blocked. Two features help with this:

- **Repeated queries:** a domain is queried again until several queries in a row find no new address. By default, only excluded domains are.
- **Cache:** with `--cache`, addresses found in earlier runs still count for some time after they were last seen.

| Flag | Default | Description |
|------|---------|-------------|
| `--exclude-confirm-queries` | `4` | Stop after this many queries in a row without a new address. `0` queries each domain once |
| `--exclude-max-queries` | `20` | Never query a domain more often than this in one run |
| `--input-confirm-queries` | `0` | The same for domains to block |
| `--input-max-queries` | `20` | The same for domains to block |
| `--cache` | none | File that keeps the addresses between runs. It is created if it does not exist |
| `--exclude-cache-ttl` | `10080` (7 days) | How long an address counts after it was last seen, in minutes. `0` turns the cache off for excluded domains |
| `--input-cache-ttl` | `360` (6 hours) | The same for domains to block |

The `exclude` options apply to domains in the exclusion list and to domains in your input that match a wildcard there. The `input` options apply to all others.

An address can stay blocked until its time in the cache is over, even if it now belongs to another site. Keep `--input-cache-ttl` short to limit this. Exclusions always win over addresses from the cache.

If the cache file is damaged, or is not a cache file, the tool logs an error, continues without it and does not change the file.

### Choosing the values

When these features are used, the summary shows what they did:

```
Exclude queries: 118 for 20 names (5.9 per name), 14 extra addresses, longest gap 3, 1 at maximum
Exclude cache:   6 remembered addresses added, longest absence 52 h
```

| Value | Meaning | What to do |
|-------|---------|------------|
| `per name` | Average number of queries for each domain | One more than the confirm value means that few domains needed extra queries |
| `longest gap` | The most queries in a row that found nothing new before another address appeared | If it is often just below the confirm value, raise that value |
| `at maximum` | Domains that reached the maximum before their addresses were confirmed | Raise the maximum, or use the cache |
| `remembered addresses added` | Addresses from the cache that this run did not find | If there are many, more confirm queries may help |
| `longest absence` | The longest time an address was missing from the answers before it came back | If it is close to the cache time or above it, keep addresses for longer |

Use `--log-level info` to see which domains needed more queries or used the cache.

## Logging and summary

Only errors are logged by default. Use `--log-level warn` to see which domains in a list failed, completely or in part, `info` to follow the progress, or `debug` to investigate a problem.

A summary is printed at the end of each run, unless `--quiet` is used:

```
Resolved:  950 domains, 2100 IPs
Dedup:     40 input entries removed, 25 duplicate IPs collapsed
Excluded:  30 IPs (3 domains, 2 CIDR)
Split:     1 networks
Covered:   12 entries
Passthrough: 5 IPs, 2 CIDRs
Failed:    50 input domains (10 network, 40 DNS server)
Time:      12.5s
```

`Excluded` counts the lines commented out because of the exclusion list. The numbers in parentheses are how many domain and address entries of that list matched. `Split` counts the networks split around an exclusion. `Covered` counts the entries commented out because a network in the blocklist already contains them. `Passthrough` counts the IP addresses and networks (CIDRs) copied from the input. There are more lines when [repeated queries or the cache](#choosing-the-values) are used.

## Running with Docker

The Docker image downloads the configured domain lists, resolves them, and updates the blocklist file on a schedule.

**1. Create the folders:**

```sh
mkdir -p blocklist/config blocklist/data
cd blocklist
```

**2. List your sources** in `config/sources.txt`, one per line. Each can be a URL or the name of a file you put in `config/`. For example:

```
https://example.com/domains.txt
```

To keep some IPs, networks or domains out of the blocklist, add a `config/exclusions.txt` file using the [exclusion list format](#exclusion-list-format).

**3. Create `docker-compose.yml`:**

```yaml
services:
  blocklist:
    image: ghcr.io/galmeida/blocklist-dns-resolver:latest
    restart: unless-stopped
    user: "1000:1000"  # user and group the container runs as, needs write access to ./data
    environment:
      DNS_SERVER: "<dns-server>"  # replace with an IP, or remove to use the system resolver
    volumes:
      - ./config:/config:ro
      - ./data:/data
```

**4. Start it:**

```sh
docker compose up -d
```

The blocklist is written to `data/blocklist.txt`. If the file is missing, check `docker compose logs` for errors.

Changes to your sources and exclusions are picked up at the next update. To apply them immediately, run `docker compose restart`.

### Settings

Change these under `environment`:

| Variable | Default | Description |
|----------|---------|-------------|
| `RESOLVE_INTERVAL` | `7200` | How often to update the blocklist, in seconds |
| `FETCH_INTERVAL` | `43200` | How often to download your source URLs again, in seconds |
| `DNS_SERVER` | system resolver | DNS server used to resolve the names. Use one that does not [filter results](#running-behind-a-dns-filter) |
| `THREADS` | `50` | How many domains to resolve at the same time |
| `OUTPUT_FILE` | `blocklist.txt` | Name of the blocklist file |
| `EXCLUDE_CONFIRM_QUERIES`, `INPUT_CONFIRM_QUERIES` | `4`, `0` | When to stop querying domains with [changing addresses](#changing-addresses) |
| `EXCLUDE_MAX_QUERIES`, `INPUT_MAX_QUERIES` | `20`, `20` | How often to query such a domain at most |
| `EXCLUDE_CACHE_TTL`, `INPUT_CACHE_TTL` | `10080`, `360` | How long to remember addresses, in minutes. `0` turns this off |

Addresses are remembered in `data/dns-cache.txt`. You can delete this file to start again. The log shows the [summary lines](#choosing-the-values) that help to choose these values, and how long each update took to resolve.

### When something fails

It is normal for some domains not to resolve; the log shows how many. If a source cannot be downloaded, its last downloaded copy is used. If an update fails completely, or a domain in your exclusion list cannot be resolved, your existing blocklist is left as it is.

If a domain in your exclusion list keeps failing, fix or remove it, because the blocklist is not updated until then. Docker reports the container as unhealthy when there has been no successful update for three times `RESOLVE_INTERVAL`, which is 6 hours by default.

The image is available for `amd64` only. On other systems, such as a Raspberry Pi, replace the `image` line with `build: https://github.com/galmeida/blocklist-dns-resolver.git`.

## License

See [LICENSE](LICENSE).
