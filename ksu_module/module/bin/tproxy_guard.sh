#!/system/bin/sh
# Zero-power crash guard & bounded auto-recovery wrapper for mihomo_tproxy_ksu

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/common.sh"

GUARD_MAX_RESTARTS="${MIHOMO_TPROXY_GUARD_MAX_RESTARTS:-3}"
GUARD_WINDOW_SEC="${MIHOMO_TPROXY_GUARD_WINDOW:-120}"
GUARD_RESTART_DELAY="${MIHOMO_TPROXY_GUARD_DELAY:-2}"

STOPPING=0
CHILD_PID=""
SLEEP_PID=""
RESTART_TIMES=""

log_guard() {
    _ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf 'unknown-time')
    printf '[%s] [tproxy_guard] %s\n' "$_ts" "$1" >>"$LOGS_DIR/mihomo.log" 2>/dev/null || :
}

rotate_mihomo_log() {
    if [ -f "$LOGS_DIR/mihomo.log" ]; then
        _log_sz=$(wc -c <"$LOGS_DIR/mihomo.log" 2>/dev/null | tr -dc '0-9')
        if [ -n "$_log_sz" ] && [ "$_log_sz" -gt 1048576 ]; then
            mv -f "$LOGS_DIR/mihomo.log" "$LOGS_DIR/mihomo.log.1" 2>/dev/null || :
            chmod 600 "$LOGS_DIR/mihomo.log.1" 2>/dev/null || :
        fi
    fi
}

is_stop_requested() {
    [ "$STOPPING" = "1" ] && return 0
    [ -f "$STOP_FLAG_FILE" ] && return 0
    _as=$(tr -d ' \t\r\n' <"$AUTOSTART_FILE" 2>/dev/null)
    [ "$_as" != "1" ] && return 0
    return 1
}

kill_child_clean() {
    _p="${1:-}"
    [ -n "$_p" ] || return 0
    if kill -0 "$_p" 2>/dev/null; then
        kill -TERM "$_p" 2>/dev/null || :
        _k=0
        while [ "$_k" -lt 10 ]; do
            kill -0 "$_p" 2>/dev/null || break
            _k=$((_k + 1))
            sleep_short
        done
        if kill -0 "$_p" 2>/dev/null; then
            kill -KILL "$_p" 2>/dev/null || :
        fi
    fi
}

cleanup_and_exit() {
    _code="${1:-0}"
    if [ -n "$SLEEP_PID" ]; then
        kill -KILL "$SLEEP_PID" 2>/dev/null || :
        SLEEP_PID=""
    fi
    if [ -n "$CHILD_PID" ]; then
        kill_child_clean "$CHILD_PID"
        wait "$CHILD_PID" 2>/dev/null || :
        CHILD_PID=""
    fi
    rm -f "$PID_FILE" "$GUARD_PID_FILE"
    exit "$_code"
}

handle_signal() {
    STOPPING=1
    cleanup_and_exit 0
}

trap 'handle_signal' TERM INT

spawn_mihomo() {
    rotate_mihomo_log
    "$BUSYBOX" setuidgid 0:"$MIHOMO_GID" "$MIHOMO_BIN" -d "$RUNTIME_DIR" -f "$RUNTIME_DIR/config.yaml" >>"$LOGS_DIR/mihomo.log" 2>&1 </dev/null &
    CHILD_PID=$!
    printf '%s\n' "$CHILD_PID" >"$PID_FILE"
    chmod 600 "$PID_FILE" 2>/dev/null || :
}

wait_api_ready() {
    _secret=$(ensure_secret 2>/dev/null) || return 1
    _i=0
    while [ "$_i" -lt 30 ]; do
        if is_stop_requested; then
            return 2
        fi
        if ! kill -0 "$CHILD_PID" 2>/dev/null; then
            return 1
        fi
        if mihomo_local_http "GET" "/version" "$_secret" "" 1; then
            return 0
        fi
        _i=$((_i + 1))
        sleep_short
    done
    return 1
}

ensure_dirs || exit 1
printf '%s\n' "$$" >"$GUARD_PID_FILE"
chmod 600 "$GUARD_PID_FILE" 2>/dev/null || :

# Initial launch (tproxy_ctl.sh verifies /version and applies TPROXY rules)
spawn_mihomo

while :; do
    _rc=0
    wait "$CHILD_PID" || _rc=$?
    CHILD_PID=""
    rm -f "$PID_FILE"

    if is_stop_requested; then
        rm -f "$GUARD_PID_FILE"
        exit 0
    fi

    # UNEXPECTED CRASH PATH: immediately clear TPROXY rules so phone never loses internet
    "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :
    log_guard "mihomo exited unexpectedly (code=${_rc}), cleared TPROXY rules"
    notify_tile_sync

    # Bounded crash-loop protection (max 3 restarts within 120s window)
    while :; do
        _now=$(date +%s 2>/dev/null | tr -dc '0-9')
        [ -n "$_now" ] || _now=0
        _kept=""
        _count=0
        for _t in $RESTART_TIMES; do
            _age=$((_now - _t))
            if [ "$_age" -ge 0 ] && [ "$_age" -lt "$GUARD_WINDOW_SEC" ]; then
                _kept="$_kept $_t"
                _count=$((_count + 1))
            fi
        done
        RESTART_TIMES="${_kept# }"

        if [ "$_count" -ge "$GUARD_MAX_RESTARTS" ]; then
            log_guard "crash limit reached, staying in direct mode"
            rm -f "$PID_FILE" "$GUARD_PID_FILE"
            notify_tile_sync
            exit 1
        fi

        if [ -n "$RESTART_TIMES" ]; then
            RESTART_TIMES="$RESTART_TIMES $_now"
        else
            RESTART_TIMES="$_now"
        fi

        if [ "$GUARD_RESTART_DELAY" -gt 0 ] 2>/dev/null; then
            sleep "$GUARD_RESTART_DELAY" &
            SLEEP_PID=$!
            wait "$SLEEP_PID" 2>/dev/null || :
            SLEEP_PID=""
        fi

        if is_stop_requested; then
            rm -f "$PID_FILE" "$GUARD_PID_FILE"
            exit 0
        fi
        if is_tun_present; then
            log_guard "tun0 detected during crash recovery, staying in direct mode"
            rm -f "$PID_FILE" "$GUARD_PID_FILE"
            notify_tile_sync
            exit 0
        fi

        log_guard "attempting automatic restart ($((_count + 1))/${GUARD_MAX_RESTARTS} in ${GUARD_WINDOW_SEC}s window)"
        spawn_mihomo

        _wrc=0
        wait_api_ready || _wrc=$?
        if [ "$_wrc" -eq 2 ] || is_stop_requested; then
            cleanup_and_exit 0
        fi
        if [ "$_wrc" -ne 0 ]; then
            log_guard "restarted mihomo failed readiness check, clearing rules"
            "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :
            kill_child_clean "$CHILD_PID"
            wait "$CHILD_PID" 2>/dev/null || :
            CHILD_PID=""
            rm -f "$PID_FILE"
            notify_tile_sync
            continue
        fi

        if is_tun_present; then
            log_guard "tun0 detected before re-applying rules, aborting recovery"
            "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :
            kill_child_clean "$CHILD_PID"
            wait "$CHILD_PID" 2>/dev/null || :
            CHILD_PID=""
            rm -f "$PID_FILE" "$GUARD_PID_FILE"
            notify_tile_sync
            exit 0
        fi

        if ! "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" apply >/dev/null 2>&1; then
            log_guard "failed to re-apply TPROXY rules during recovery, rolling back"
            "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :
            kill_child_clean "$CHILD_PID"
            wait "$CHILD_PID" 2>/dev/null || :
            CHILD_PID=""
            rm -f "$PID_FILE"
            notify_tile_sync
            continue
        fi

        if is_stop_requested; then
            "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :
            cleanup_and_exit 0
        fi

        log_guard "mihomo auto-recovered (pid=${CHILD_PID}) and TPROXY rules re-applied"
        notify_tile_sync
        break
    done
done
