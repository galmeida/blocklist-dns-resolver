#!/bin/sh
# Healthy while the last successful update is newer than 3 x RESOLVE_INTERVAL and
# the last complete fetch is newer than 3 x FETCH_INTERVAL.
set -u

data="${DATA_DIR:-/data}"
status=0

check() {
	file="$data/$1"
	max_age=$((3 * $2))
	if [ ! -f "$file" ]; then
		echo "unhealthy: $1 missing"
		status=1
		return
	fi
	age=$(($(date +%s) - $(stat -c %Y "$file")))
	if [ "$age" -gt "$max_age" ]; then
		echo "unhealthy: $1 is ${age}s old (limit ${max_age}s)"
		status=1
	else
		echo "ok: $1 is ${age}s old"
	fi
}

check last-success "${RESOLVE_INTERVAL:-7200}"
check last-fetch "${FETCH_INTERVAL:-43200}"
exit "$status"
