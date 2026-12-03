#!/bin/sh
# VPN Optimizer delay scan v3.0

umask 077
CONFIG="/opt/etc/vpn-optimizer.conf"
/opt/bin/python3 /opt/lib/vpn-optimizer/common.py --shell "$CONFIG" >/dev/null || exit 1

mihomo()
{
    /opt/bin/python3 /opt/lib/vpn-optimizer/mihomo.py "$@"
}

CACHE="/opt/var/run/vpn-delay.cache"
LASTFILE="/opt/var/run/vpn-delay.last"
LOG="/opt/var/log/vpn-watchdog.log"

LOCK="/tmp/vpn-delay-scan.lock"


INTERVAL=86400
RETRY_AFTER=3600
CONCURRENCY=4
PROGRESS_STEP=40
MODE="${1:-normal}"

mkdir -p /opt/var/run /opt/var/log

NOW=$(date +%s)
LAST=0

[ -f "$LASTFILE" ] && LAST=$(cat "$LASTFILE" 2>/dev/null)
[ -n "$LAST" ] || LAST=0

AGE=$((NOW - LAST))

# Обычно полный scan нужен только раз в 24 часа.
# Ночной optimizer вызывает --force после refresh подписки.
if [ "$MODE" != "--force" ]; then
    [ "$AGE" -lt "$INTERVAL" ] && exit 0
fi

if ! mkdir "$LOCK" 2>/dev/null; then
    [ "$MODE" = "--force" ] && exit 2
    exit 0
fi
WORK=$(mktemp -d /tmp/vpn-delay-scan.XXXXXX) || {
    rmdir "$LOCK"
    exit 1
}

trap 'rm -rf "$LOCK" "$WORK"' EXIT INT TERM

log()
{
    LINE="$(date '+%Y-%m-%d %H:%M:%S') $*"
    echo "$LINE" >> "$LOG"
    [ "$MODE" = "--force" ] && echo "$LINE"
}

MEMBERS=$(mihomo members) || MEMBERS=""
if [ -z "$MEMBERS" ]; then
    log "DELAY-SCAN ERROR: cannot read selector members"
    echo $((NOW - INTERVAL + RETRY_AFTER)) > "$LASTFILE"
    exit 1
fi

TOTAL_EXPECTED=$(printf '%s\n' "$MEMBERS" | awk 'NF {n++} END {print n+0}')
log "DELAY-SCAN: starting $TOTAL_EXPECTED servers, concurrency=$CONCURRENCY"

probe_one()
{
    TAG="$1"
    OUT="$2"

    DELAY=$(mihomo delay "$TAG") || DELAY=0

    echo "$TAG $DELAY $(date +%s)" > "$OUT"
}

N=0
BATCH=0
NEXT_PROGRESS=$PROGRESS_STEP

while read -r TAG TYPE
do
    [ -z "$TAG" ] && continue

    N=$((N + 1))
    BATCH=$((BATCH + 1))

    probe_one "$TAG" "$WORK/$N" &

    if [ "$BATCH" -ge "$CONCURRENCY" ]; then
        wait
        BATCH=0

        if [ "$N" -ge "$NEXT_PROGRESS" ]; then
            log "DELAY-SCAN: progress $N/$TOTAL_EXPECTED"
            while [ "$NEXT_PROGRESS" -le "$N" ]
            do
                NEXT_PROGRESS=$((NEXT_PROGRESS + PROGRESS_STEP))
            done
        fi
    fi
done <<MEMBER_DATA
$MEMBERS
MEMBER_DATA

wait

TMP="$CACHE.tmp.$$"
: > "$TMP"

for F in "$WORK"/*
do
    [ -f "$F" ] && cat "$F" >> "$TMP"
done

TOTAL=$(wc -l < "$TMP")
OK=$(awk '$2 > 0 {n++} END {print n+0}' "$TMP")

if [ "$TOTAL" -eq 0 ] || [ "$OK" -eq 0 ]; then
    rm -f "$TMP"

    # Старый cache оставляем. Следующая попытка через час.
    echo $((NOW - INTERVAL + RETRY_AFTER)) > "$LASTFILE"

    log "DELAY-SCAN ERROR: no usable results"
    exit 1
fi

mv "$TMP" "$CACHE"
echo "$NOW" > "$LASTFILE"

log "DELAY-SCAN: measured $OK/$TOTAL servers"

exit 0
