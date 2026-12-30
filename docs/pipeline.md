# How a blocklist is built

The tool collects every address first, and only then decides what to block. This way, the order of your lists never affects the result, and an exclusion applies to an address no matter which entry it came from.

```mermaid
flowchart TD
    I[Domain list] --> P[1. Read and clean up]
    E[Exclusion list] --> P
    P -->|domain names| R[2. Resolve]
    P -->|IP addresses and networks| C[3. Collect and sort]
    R --> C
    C --> D[4. Decide]
    D --> O[Blocklist]
```

## Steps

**1. Read and clean up.** Each line is an IP address, a network or a domain name. Entries are converted to one form, so that `Example.COM.` and `example.com` count as the same entry, and duplicates are removed.

**2. Resolve.** Each domain name is looked up for IPv4 and IPv6 addresses, several names at a time. Names in the exclusion list go first. Temporary failures are retried.

Some names return different addresses each time. Excluded names are therefore queried again until several queries in a row find nothing new. If a cache file is used, addresses found in earlier runs are added too, until they expire.

Input names that match an exclusion are resolved too. Their addresses are needed to exclude the same addresses elsewhere in the list.

**3. Collect and sort.** The addresses to block and the addresses to exclude go into two separate lists, each sorted by address. Every address keeps track of where it came from.

**4. Decide.** A network that contains an excluded address is first split into smaller networks that leave it out, so that the rest stays blocked. Equal addresses are merged into one entry with all its sources. The first rule that applies decides what happens to it:

| Rule | Result |
|------|--------|
| It is inside an exclusion | Commented out as `excluded` |
| It is inside a network that is already blocked | Commented out as `covered` |
| Neither | Blocked |

## Example

Input, where `www.example.com` resolves to `192.0.2.10` and `203.0.113.5`, `ads.example.net` to `192.0.2.20`, and `cdn.example.org` to `198.51.100.7`:

```
www.example.com
ads.example.net
cdn.example.org
192.0.2.10
198.51.100.7
203.0.113.0/24
```

Exclusion list:

```
*.example.org             # shared CDN
```

Result:

```
192.0.2.10                              # www.example.com, 192.0.2.10
192.0.2.20                              # ads.example.net
# 198.51.100.7 - excluded: *.example.org (cdn.example.org, 198.51.100.7) [shared CDN]
203.0.113.0/24                          # 203.0.113.0/24
# 203.0.113.5 - covered by 203.0.113.0/24 (www.example.com)
```

- `192.0.2.10` was listed twice, as an address and through a domain, but is blocked once.
- `198.51.100.7` was also listed directly. It is still excluded, because `cdn.example.org` matches the wildcard and resolves to it.
- `203.0.113.5` needs no line of its own, because its network is already blocked.

## When a lookup fails

| Name | What happens |
|------|--------------|
| In the domain list | The run continues with the addresses that were found or are in the cache, and the failure is logged |
| In the exclusion list | The run stops without a blocklist, because an address you want to keep reachable could end up in it |

This also applies when only the IPv4 or only the IPv6 lookup fails. A name that simply has no address of one type is not a failure.

The cache does not replace a failed lookup of a name in the exclusion list, because it could hide a mistake in that list. Only the first query of a name can fail; the repeated ones just add addresses.

## Limitations

- Splitting a network adds lines. Excluding one address from a `/24` gives 8 smaller networks, and from an IPv6 `/32` it gives 96.
- There is no limit on the size of a listed network. An entry such as `0.0.0.0/0` blocks everything that is not excluded, so use sources you trust.
- A wildcard exclusion only knows the names that appear in the domain list. DNS cannot list all the names under a domain.
- The result is a snapshot. Addresses change, so run the tool regularly.
- Repeated queries cannot find every address. A DNS server may repeat the same answer for a while, and then only the cache helps, over several runs.
- An address from the cache may no longer belong to its domain.
