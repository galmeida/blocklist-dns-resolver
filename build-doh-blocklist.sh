#!/bin/sh
set -eu

# --- Configuration -----------------------------------------------------------
# Path to the blocklist-dns-resolver binary
RESOLVER="/usr/local/bin/blocklist-dns-resolver"

# Path to the IP/domain exclusion list
EXCLUDE_LIST="/etc/dns-blocklist/exclusions.txt"

# Output blocklist file loaded by the firewall
OUTPUT="/etc/dns-blocklist/blocklist.txt"

# Syslog tag for all diagnostic messages
LOG_TAG="dns-blocklist"

# Upstream domain list URLs (one per line)
SOURCES="
https://raw.githubusercontent.com/dibdot/DoH-IP-blocklists/master/doh-domains.txt
https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/doh.txt
"

# --- Helper functions --------------------------------------------------------
log_info()  { logger -t "$LOG_TAG" -- "$*"; }
log_error() { logger -t "$LOG_TAG" -- "ERROR: $*"; echo >&2 "ERROR: $*"; }
die()       { log_error "$@"; exit 1; }

# --- Cleanup -----------------------------------------------------------------
cleanup() {
    if [ -n "${WORKDIR:-}" ] && [ -d "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}

# --- Validation --------------------------------------------------------------
[ -n "${OUTPUT:-}" ] || die "OUTPUT variable is not set"
[ -x "$RESOLVER" ]  || die "resolver not found or not executable: $RESOLVER"

# --- Setup -------------------------------------------------------------------
WORKDIR=$(mktemp -d) || die "cannot create temp directory"
trap cleanup EXIT INT TERM HUP

log_info "starting blocklist build"

# --- Download ----------------------------------------------------------------
domains="$WORKDIR/domains.txt"
candidate="$WORKDIR/candidate.txt"
source_count=0

for url in $SOURCES; do
    log_info "fetching $url"
    curl -sSf -o "$WORKDIR/source.txt" "$url" || die "download failed: $url"
    cat "$WORKDIR/source.txt" >> "$domains"
    rm -f "$WORKDIR/source.txt"
    source_count=$((source_count + 1))
done
domain_count=$(grep -cve '^[[:space:]]*$' -e '^[[:space:]]*#' "$domains" || true)
log_info "downloaded $domain_count domains from $source_count sources"

# --- Header ------------------------------------------------------------------
{
    echo "########"
    echo "# Generated: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    for url in $SOURCES; do
        echo "# Source: $url"
    done
    echo "# Domains: $domain_count"
    echo "# Exclusions: $EXCLUDE_LIST"
    echo "########"
} > "$candidate"

# --- Resolve -----------------------------------------------------------------
resolver_rc=0
"$RESOLVER" \
    --threads 50 \
    --exclude "$EXCLUDE_LIST" \
    --quiet \
    < "$domains" >> "$candidate" || resolver_rc=$?
if [ "$resolver_rc" -ne 0 ]; then
    case "$resolver_rc" in
        1) meaning="invalid domain name" ;;
        2) meaning="network error" ;;
        3) meaning="DNS server error" ;;
        4) meaning="CNAME chain error" ;;
        5) meaning="multiple error types" ;;
        6) meaning="internal error" ;;
        *) meaning="unknown error" ;;
    esac
    case "$resolver_rc" in
        2|6) die "resolver failed (exit $resolver_rc: $meaning)" ;;
        *)   log_info "resolver exited with non-fatal code $resolver_rc: $meaning" ;;
    esac
fi
log_info "resolver completed"

# --- Guard & replace ---------------------------------------------------------
ip_count=$(grep -cve '^[[:space:]]*$' -e '^[[:space:]]*#' "$candidate" || true)
if [ "$ip_count" -eq 0 ]; then
    die "candidate blocklist contains no IP entries; keeping existing $OUTPUT"
fi

mv "$candidate" "$OUTPUT"
log_info "blocklist updated: $OUTPUT ($ip_count entries)"
