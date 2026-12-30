#!/bin/sh
# Container entrypoint: keep cached copies of the domain lists fresh, resolve
# them to IPs on a fixed interval and publish the result atomically.
set -u

RESOLVE_INTERVAL="${RESOLVE_INTERVAL:-7200}"
FETCH_INTERVAL="${FETCH_INTERVAL:-43200}"
DNS_SERVER="${DNS_SERVER:-}" # empty: use the system resolver
THREADS="${THREADS:-50}"
OUTPUT_FILE="${OUTPUT_FILE:-blocklist.txt}"
EXCLUDE_CONFIRM_QUERIES="${EXCLUDE_CONFIRM_QUERIES:-4}"
EXCLUDE_MAX_QUERIES="${EXCLUDE_MAX_QUERIES:-20}"
EXCLUDE_CACHE_TTL="${EXCLUDE_CACHE_TTL:-10080}"
INPUT_CONFIRM_QUERIES="${INPUT_CONFIRM_QUERIES:-0}"
INPUT_MAX_QUERIES="${INPUT_MAX_QUERIES:-20}"
INPUT_CACHE_TTL="${INPUT_CACHE_TTL:-360}"

CONFIG_DIR="${CONFIG_DIR:-/config}"
DATA_DIR="${DATA_DIR:-/data}"
RESOLVER="${RESOLVER:-/usr/local/bin/blocklist-dns-resolver}"

SOURCES_FILE="$CONFIG_DIR/sources.txt"
EXCLUDE_FILE="$CONFIG_DIR/exclusions.txt"
CACHE_DIR="$DATA_DIR/sources"
OUTPUT="$DATA_DIR/$OUTPUT_FILE"
SUCCESS_FILE="$DATA_DIR/last-success"
FETCH_FILE="$DATA_DIR/last-fetch"
DNS_CACHE_FILE="$DATA_DIR/dns-cache.txt"

workdir=""
tmpfile=""
child=""
first_fetch=1
cycle_start=""

log() { echo "$*"; }
warn() { echo >&2 "WARNING: $*"; }
error() { echo >&2 "ERROR: $*"; }

cleanup() {
	[ -n "$child" ] && kill "$child" 2>/dev/null
	[ -n "$workdir" ] && rm -rf "$workdir"
	[ -n "$tmpfile" ] && rm -f "$tmpfile"
	child=""
	workdir=""
	tmpfile=""
}

on_signal() {
	log "stopping"
	cleanup
	exit 0
}
trap on_signal TERM INT HUP

# Run a command in the background and wait for it, so that a signal
# interrupts the wait immediately instead of after the command finishes.
# The command's stdin is /dev/null.
run() {
	"$@" &
	child=$!
	wait "$child"
	rc=$?
	child=""
	return "$rc"
}

is_uint() {
	case "$1" in
	'' | *[!0-9]*) return 1 ;;
	esac
}

check_positive() {
	if ! is_uint "$2" || [ "$2" -eq 0 ]; then
		error "$1 must be a positive integer, got '$2'"
		exit 1
	fi
}

check_not_negative() {
	if ! is_uint "$2"; then
		error "$1 must be 0 or a positive integer, got '$2'"
		exit 1
	fi
}

is_url() {
	case "$1" in
	http://* | https://*) return 0 ;;
	esac
	return 1
}

timestamp() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }

# Print the modification time of a file as an ISO 8601 UTC timestamp.
file_time() { date -u -r "$1" '+%Y-%m-%dT%H:%M:%SZ'; }

# Print the age of a file in seconds.
file_age() { echo $(($(date +%s) - $(stat -c %Y "$1"))); }

# Print the cache file name for a URL: a readable, filesystem-safe prefix
# plus a hash of the full URL, so that distinct URLs never collide.
cache_name() {
	prefix=$(printf '%s' "$1" | sed 's|^[a-zA-Z]*://||; s|[^A-Za-z0-9._-]|_|g' | cut -c 1-80)
	hash=$(printf '%s' "$1" | sha256sum | cut -c 1-12)
	echo "$prefix-$hash.txt"
}

# Write a timestamp to a file in $DATA_DIR atomically, with mode 0644.
write_stamp() {
	tmpfile="$1.tmp"
	if ! timestamp >"$tmpfile" || ! chmod 0644 "$tmpfile" || ! mv -f "$tmpfile" "$1"; then
		error "cannot write $1"
		return 1
	fi
	tmpfile=""
}

# Parse sources.txt into $workdir/sources, one entry per line.
read_sources() {
	if [ ! -r "$SOURCES_FILE" ]; then
		error "cannot read $SOURCES_FILE"
		return 1
	fi
	tr -d '\r' <"$SOURCES_FILE" |
		sed 's/^[[:space:]]*//; s/[[:space:]]*$//; /^$/d; /^#/d' >"$workdir/sources"
	if [ ! -s "$workdir/sources" ]; then
		error "no sources listed in $SOURCES_FILE"
		return 1
	fi
}

# Remove cached copies of URLs that are no longer listed.
prune_cache() {
	[ -d "$CACHE_DIR" ] || return 0
	: >"$workdir/keep"
	while IFS= read -r entry; do
		is_url "$entry" && cache_name "$entry" >>"$workdir/keep"
	done <"$workdir/sources"
	for f in "$CACHE_DIR"/*; do
		[ -e "$f" ] || continue
		if ! grep -qxF "${f##*/}" "$workdir/keep"; then
			rm -f "$f" && log "removed cached copy $f"
		fi
	done
}

# Download one URL to its cache file. The cached copy is only replaced by
# a successful, non-empty download.
fetch_one() {
	cache="$CACHE_DIR/$(cache_name "$1")"
	tmpfile="$cache.tmp"
	if ! run curl -fsSL --connect-timeout 20 --max-time 300 --retry 2 \
		-o "$tmpfile" "$1" 2>"$workdir/curl.err"; then
		error "fetch failed: $1: $(head -n 1 "$workdir/curl.err")"
		rm -f "$tmpfile"
		tmpfile=""
		return 1
	fi
	if [ ! -s "$tmpfile" ]; then
		error "fetch failed: $1: empty response"
		rm -f "$tmpfile"
		tmpfile=""
		return 1
	fi
	if ! chmod 0644 "$tmpfile" || ! mv -f "$tmpfile" "$cache"; then
		error "cannot write $cache"
		rm -f "$tmpfile"
		tmpfile=""
		return 1
	fi
	tmpfile=""
}

# Fetch cycle: download every URL source at start-up, then whenever
# last-fetch is missing or older than FETCH_INTERVAL, or a listed URL has
# no cached copy yet. If a source fails, the cycle stays open and the next
# resolve run retries only the sources not yet fetched in this cycle.
# last-fetch is written once every URL source of the cycle has succeeded.
fetch_sources() {
	grep -E '^https?://' "$workdir/sources" >"$workdir/urls"
	url_count=$(wc -l <"$workdir/urls")

	retry=0
	if [ -n "$cycle_start" ]; then
		retry=1
	else
		start_cycle=$first_fetch
		[ -f "$FETCH_FILE" ] && [ "$(file_age "$FETCH_FILE")" -lt "$FETCH_INTERVAL" ] || start_cycle=1
		while IFS= read -r entry; do
			[ -f "$CACHE_DIR/$(cache_name "$entry")" ] || start_cycle=1
		done <"$workdir/urls"
		[ "$start_cycle" -eq 1 ] || return 0
		cycle_start=$(date +%s)
	fi
	first_fetch=0

	: >"$workdir/due"
	while IFS= read -r entry; do
		cache="$CACHE_DIR/$(cache_name "$entry")"
		if [ "$retry" -eq 0 ] || [ ! -f "$cache" ] ||
			[ "$(stat -c %Y "$cache")" -lt "$cycle_start" ]; then
			echo "$entry" >>"$workdir/due"
		fi
	done <"$workdir/urls"
	due_count=$(wc -l <"$workdir/due")

	if [ "$due_count" -gt 0 ]; then
		if ! mkdir -p "$CACHE_DIR" 2>/dev/null; then
			error "cannot create $CACHE_DIR"
			return 1
		fi
		if [ "$retry" -eq 1 ]; then
			log "fetch retry: $due_count of $url_count sources"
		else
			log "fetch started: $url_count sources"
		fi
		failed=0
		while IFS= read -r entry; do
			fetch_one "$entry" || failed=$((failed + 1))
		done <"$workdir/due"
		if [ "$failed" -gt 0 ]; then
			error "fetch incomplete: $failed of $url_count sources failed, using cached copies"
			return 1
		fi
	fi
	cycle_start=""
	log "fetch done: $url_count sources"
	write_stamp "$FETCH_FILE"
}

# Combine every source into $workdir/domains.txt: cached copies for URLs,
# files in $CONFIG_DIR read directly.
collect_domains() {
	domains="$workdir/domains.txt"
	: >"$domains"
	: >"$workdir/header"
	source_count=0
	while IFS= read -r entry; do
		if is_url "$entry"; then
			file="$CACHE_DIR/$(cache_name "$entry")"
			if [ ! -f "$file" ]; then
				error "no cached copy of $entry"
				return 1
			fi
			echo "# Source: $entry (fetched $(file_time "$file"))" >>"$workdir/header"
		else
			file="$CONFIG_DIR/$entry"
			if [ ! -r "$file" ]; then
				error "cannot read source file: $file"
				return 1
			fi
			echo "# Source: $entry (local file)" >>"$workdir/header"
		fi
		# A trailing newline keeps the last line of one source from merging
		# with the first line of the next.
		if ! {
			cat "$file"
			echo
		} >>"$domains"; then
			error "cannot read $file"
			return 1
		fi
		source_count=$((source_count + 1))
	done <"$workdir/sources"
}

# Run the resolver over $workdir/domains.txt. Names that fail to resolve
# (NXDOMAIN, SERVFAIL, timeouts) are expected in these lists: whatever the
# exit code, they only produce one warning line. The run fails only when the
# resolver did not get to resolve anything (no summary on stderr) or reports
# an internal error.
resolve() {
	set -- --threads "$THREADS" --cache "$DNS_CACHE_FILE" \
		--exclude-confirm-queries "$EXCLUDE_CONFIRM_QUERIES" \
		--exclude-max-queries "$EXCLUDE_MAX_QUERIES" \
		--exclude-cache-ttl "$EXCLUDE_CACHE_TTL" \
		--input-confirm-queries "$INPUT_CONFIRM_QUERIES" \
		--input-max-queries "$INPUT_MAX_QUERIES" \
		--input-cache-ttl "$INPUT_CACHE_TTL"
	if [ -n "$DNS_SERVER" ]; then
		set -- "$@" --server "$DNS_SERVER"
	fi
	if [ -f "$EXCLUDE_FILE" ]; then
		set -- "$@" --exclude "$EXCLUDE_FILE"
	fi

	# Not through run(): an asynchronous command gets /dev/null as stdin
	# unless the redirection is on the command itself.
	"$RESOLVER" "$@" <"$workdir/domains.txt" >"$workdir/ips.txt" 2>"$workdir/resolver.log" &
	child=$!
	resolver_rc=0
	wait "$child" || resolver_rc=$?
	child=""

	esc=$(printf '\033')
	if ! grep -q '^Resolved:' "$workdir/resolver.log"; then
		message=$(sed "s/$esc\[[0-9;]*m//g; s/^.*ERROR [^:]*: //" "$workdir/resolver.log" | grep . | tail -n 1)
		error "resolver failed (exit $resolver_rc): ${message:-no output}"
		return 1
	fi
	if [ "$resolver_rc" -eq 6 ]; then
		error "resolver failed (exit 6: internal error)"
		return 1
	fi

	resolved=$(sed -n 's/^Resolved: *\([0-9][0-9]*\) domains.*/\1/p' "$workdir/resolver.log")
	failed=$(sed -n 's/^Failed: *\([0-9][0-9]*\) input domains.*/\1/p' "$workdir/resolver.log")
	breakdown=$(sed -n 's/^Failed: *[0-9][0-9]* input domains (\(.*\))$/\1/p' "$workdir/resolver.log")
	excluded_failed=$(sed -n 's/^[A-Za-z: ]*\([0-9][0-9]*\) exclusion entries (\(.*\))$/\1 (\2)/p' "$workdir/resolver.log")
	resolve_time=$(sed -n 's/^Time: *//p' "$workdir/resolver.log")
	failed=${failed:-0}
	total=$((resolved + failed))
	if [ "$failed" -gt 0 ]; then
		warn "$failed of $total names did not resolve ($breakdown)"
	fi
	if [ -n "$excluded_failed" ]; then
		warn "exclusion entries did not resolve: $excluded_failed"
	fi
	# Show what repeated queries and the cache did, to help choose the settings.
	sed -n '/^Exclude [a-z]*:/p; /^Input [a-z]*:/p' "$workdir/resolver.log"
	cache_error=$(sed -n "s/$esc\[[0-9;]*m//g; s/^.*ERROR [^:]*: \(cannot [a-z]* cache file\)/\1/p" "$workdir/resolver.log")
	if [ -n "$cache_error" ]; then
		warn "$cache_error"
	fi
}

# Count active entries in the resolver output: lines that start with an IP
# address or network. Excluded entries are written commented out ("# <ip> -
# excluded: ...") and are not counted. This number is written to the header
# as "# Output entries:" and is also the one the empty-result check uses.
count_entries() {
	grep -cE '^[0-9A-Fa-f:][0-9A-Fa-f:.]*(/[0-9]+)?([[:space:]]|$)' "$1"
}

publish() {
	input_count=$(grep -cve '^[[:space:]]*$' -e '^[[:space:]]*#' "$workdir/domains.txt")
	output_count=$(count_entries "$workdir/ips.txt")
	if [ "$output_count" -eq 0 ]; then
		error "result contains no active IP entries; keeping existing $OUTPUT"
		return 1
	fi

	if ! tmpfile=$(mktemp "$DATA_DIR/.$OUTPUT_FILE.XXXXXX" 2>/dev/null); then
		tmpfile=""
		error "cannot create temp file in $DATA_DIR"
		return 1
	fi
	if ! {
		echo "########"
		echo "# Generated: $(timestamp)"
		echo "# Generator: $("$RESOLVER" --version)"
		cat "$workdir/header"
		[ -f "$EXCLUDE_FILE" ] && echo "# Exclusions: ${EXCLUDE_FILE##*/} (local file)"
		echo "# DNS server: ${DNS_SERVER:-system resolver}"
		echo "# Input entries: $input_count"
		echo "# Output entries: $output_count"
		echo "########"
		cat "$workdir/ips.txt"
	} >"$tmpfile"; then
		error "cannot write $tmpfile"
		return 1
	fi

	# mktemp creates files with mode 0600; readers may run as another uid.
	if ! chmod 0644 "$tmpfile" || ! mv -f "$tmpfile" "$OUTPUT"; then
		error "cannot publish $OUTPUT"
		return 1
	fi
	tmpfile=""
	log "updated $OUTPUT: $output_count output entries from $input_count input entries, $source_count sources, resolved in $resolve_time"
	write_stamp "$SUCCESS_FILE"
}

run_once() {
	if ! workdir=$(mktemp -d 2>/dev/null); then
		workdir=""
		error "cannot create temp directory"
		return 1
	fi
	read_sources || return 1
	prune_cache
	# A failed fetch is not fatal: the resolve run uses the cached copies.
	fetch_sources
	log "resolve started"
	collect_domains && resolve && publish
}

check_positive RESOLVE_INTERVAL "$RESOLVE_INTERVAL"
check_positive FETCH_INTERVAL "$FETCH_INTERVAL"
check_positive THREADS "$THREADS"
check_positive EXCLUDE_MAX_QUERIES "$EXCLUDE_MAX_QUERIES"
check_positive INPUT_MAX_QUERIES "$INPUT_MAX_QUERIES"
check_not_negative EXCLUDE_CONFIRM_QUERIES "$EXCLUDE_CONFIRM_QUERIES"
check_not_negative INPUT_CONFIRM_QUERIES "$INPUT_CONFIRM_QUERIES"
check_not_negative EXCLUDE_CACHE_TTL "$EXCLUDE_CACHE_TTL"
check_not_negative INPUT_CACHE_TTL "$INPUT_CACHE_TTL"

log "starting: resolve interval ${RESOLVE_INTERVAL}s, fetch interval ${FETCH_INTERVAL}s, server ${DNS_SERVER:-system resolver}, output $OUTPUT"
while :; do
	if ! run_once; then
		error "update skipped; previous output left untouched"
	fi
	cleanup
	run sleep "$RESOLVE_INTERVAL"
done
