#!/system/bin/sh
# Shared constants and helpers for mihomo_tproxy_ksu

if [ -z "${MODDIR:-}" ]; then
    MODDIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd)
    [ -n "$MODDIR" ] || MODDIR="/data/adb/modules/mihomo_tproxy_ksu"
fi

DATA_DIR="${MIHOMO_TPROXY_DATA_DIR:-/data/adb/mihomo_tproxy}"
PROFILES_DIR="$DATA_DIR/profiles"
RUNTIME_DIR="$DATA_DIR/runtime"
STATE_DIR="$DATA_DIR/state"
LOGS_DIR="$DATA_DIR/logs"

LOCK_DIR="$STATE_DIR/ctl.lock"
PID_FILE="$STATE_DIR/mihomo.pid"
GUARD_PID_FILE="$STATE_DIR/guard.pid"
STOP_FLAG_FILE="$STATE_DIR/stopping"
SECRET_FILE="$STATE_DIR/api_secret"
MODE_FILE="$STATE_DIR/mode"
ACTIVE_PROFILE_FILE="$STATE_DIR/active_profile"
AUTOSTART_FILE="$STATE_DIR/autostart"
BYPASS_FILE="$STATE_DIR/bypass_packages.txt"
CORE_VER_CACHE="$STATE_DIR/core_version"

TPROXY_PORT=1536
DNS_PORT=1053
API_PORT=19097
[ -n "${MIHOMO_TPROXY_API_PORT:-}" ] && API_PORT="$MIHOMO_TPROXY_API_PORT"
MIHOMO_GID=3005
TPROXY_MARK="0x01000000"
TPROXY_MASK="0x01000000"
BYPASS_MARK="0x02000000"
BYPASS_MASK="0x02000000"
BYPASS_MARK_DEC=33554432
ROUTE_TABLE=2024
RULE_PREF=10000

BUSYBOX="${MIHOMO_TPROXY_BUSYBOX:-/data/adb/ksu/bin/busybox}"
if [ -n "${MIHOMO_TPROXY_CURL+x}" ]; then
    CURL_BIN="$MIHOMO_TPROXY_CURL"
else
    CURL_BIN=""
    for _c in /system/bin/curl /data/adb/ksu/bin/curl /vendor/bin/curl /product/bin/curl /system/xbin/curl; do
        if [ -x "$_c" ]; then
            CURL_BIN="$_c"
            break
        fi
    done
    if [ -z "$CURL_BIN" ]; then
        CURL_BIN=$(command -v curl 2>/dev/null || printf '')
    fi
fi
IP_BIN="${MIHOMO_TPROXY_IP:-/system/bin/ip}"
IPTABLES_BIN="${MIHOMO_TPROXY_IPTABLES:-/system/bin/iptables}"
IP6TABLES_BIN="${MIHOMO_TPROXY_IP6TABLES:-/system/bin/ip6tables}"
PACKAGES_LIST="${MIHOMO_TPROXY_PACKAGES_LIST:-/data/system/packages.list}"
CLASH_META_GEODATA_DIR="${MIHOMO_TPROXY_GEODATA_SRC:-/data/data/com.github.metacubex.clash.meta/files/clash}"
CLASH_META_GEODATA_MIRROR_DIR="${MIHOMO_TPROXY_GEODATA_MIRROR_SRC:-/data_mirror/data_ce/null/0/com.github.metacubex.clash.meta/files/clash}"
MIHOMO_BIN="${MIHOMO_TPROXY_BIN:-$MODDIR/bin/mihomo}"
if [ -n "${MIHOMO_TPROXY_SH:-}" ]; then
    SH_BIN="$MIHOMO_TPROXY_SH"
elif [ -x /system/bin/sh ]; then
    SH_BIN="/system/bin/sh"
else
    SH_BIN="sh"
fi

LOCK_HELD=0

has_curl() {
    [ -n "$CURL_BIN" ] && [ -x "$CURL_BIN" ]
}

mihomo_local_http() {
    _mlh_method="$1"
    _mlh_path="$2"
    _mlh_secret="$3"
    _mlh_body="${4:-}"
    _mlh_timeout="${5:-5}"

    if has_curl; then
        if [ -n "$_mlh_body" ]; then
            "$CURL_BIN" -sf --max-time "$_mlh_timeout" -X "$_mlh_method" \
                -H "Authorization: Bearer $_mlh_secret" \
                -H "Content-Type: application/json" \
                -d "$_mlh_body" \
                "http://127.0.0.1:${API_PORT}${_mlh_path}" >/dev/null 2>&1
        else
            "$CURL_BIN" -sf --max-time "$_mlh_timeout" -X "$_mlh_method" \
                -H "Authorization: Bearer $_mlh_secret" \
                "http://127.0.0.1:${API_PORT}${_mlh_path}" >/dev/null 2>&1
        fi
        return $?
    fi

    [ -x "$BUSYBOX" ] || return 1

    _mlh_status_line=$(
        if [ -n "$_mlh_body" ]; then
            _mlh_len=$(printf '%s' "$_mlh_body" | wc -c | tr -dc '0-9')
            [ -n "$_mlh_len" ] || _mlh_len=0
            printf '%s %s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
                "$_mlh_method" "$_mlh_path" "$API_PORT" "$_mlh_secret" "$_mlh_len" "$_mlh_body"
        else
            printf '%s %s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n' \
                "$_mlh_method" "$_mlh_path" "$API_PORT" "$_mlh_secret"
        fi | "$BUSYBOX" nc -w "$_mlh_timeout" 127.0.0.1 "$API_PORT" 2>/dev/null | run_awk -v cr="$(printf '\r')" 'NR == 1 { sub(cr "$", ""); print }'
    )

    case "$_mlh_status_line" in
        "HTTP/1.0 2"[0-9][0-9]|"HTTP/1.0 2"[0-9][0-9]" "*|"HTTP/1.1 2"[0-9][0-9]|"HTTP/1.1 2"[0-9][0-9]" "*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

http_download_sub() {
    _hds_url="$1"
    _hds_out="$2"
    _hds_hdr="$3"
    _hds_bypass="${4:-0}"

    rm -f "$_hds_out" "$_hds_hdr"

    if has_curl; then
        if [ "$_hds_bypass" = "1" ]; then
            [ -x "$BUSYBOX" ] || return 1
            "$BUSYBOX" setuidgid 0:"$MIHOMO_GID" "$CURL_BIN" -fsSL --connect-timeout 15 --max-time 30 \
                -A "ClashMetaForAndroid/2.11.5" \
                -D "$_hds_hdr" -o "$_hds_out" "$_hds_url" >/dev/null 2>&1 && [ -s "$_hds_out" ]
            return $?
        fi
        "$CURL_BIN" -fsSL --connect-timeout 15 --max-time 30 \
            -A "ClashMetaForAndroid/2.11.5" \
            -D "$_hds_hdr" -o "$_hds_out" "$_hds_url" >/dev/null 2>&1 && [ -s "$_hds_out" ]
        return $?
    fi

    if [ -x "$BUSYBOX" ]; then
        if [ "$_hds_bypass" = "1" ]; then
            "$BUSYBOX" setuidgid 0:"$MIHOMO_GID" "$BUSYBOX" wget -S -T 25 \
                -U "ClashMetaForAndroid/2.11.5" \
                -O "$_hds_out" "$_hds_url" >/dev/null 2>"$_hds_hdr" && [ -s "$_hds_out" ]
            return $?
        fi
        "$BUSYBOX" wget -S -T 25 \
            -U "ClashMetaForAndroid/2.11.5" \
            -O "$_hds_out" "$_hds_url" >/dev/null 2>"$_hds_hdr" && [ -s "$_hds_out" ]
        return $?
    fi

    return 1
}

run_awk() {
    if [ -x "$BUSYBOX" ]; then
        "$BUSYBOX" awk "$@"
    else
        awk "$@"
    fi
}

run_base64_decode() {
    if [ -x "$BUSYBOX" ]; then
        "$BUSYBOX" base64 -d
    else
        base64 -d
    fi
}

sleep_short() {
    if [ -x "$BUSYBOX" ]; then
        "$BUSYBOX" usleep 200000 2>/dev/null || "$BUSYBOX" sleep 1
    else
        sleep 1
    fi
}

ensure_dirs() {
    mkdir -p "$DATA_DIR" "$PROFILES_DIR" "$RUNTIME_DIR" "$STATE_DIR" "$LOGS_DIR" || return 1
    chmod 700 "$DATA_DIR" "$PROFILES_DIR" "$RUNTIME_DIR" "$STATE_DIR" "$LOGS_DIR" 2>/dev/null || :
    if [ ! -f "$MODE_FILE" ]; then
        printf 'rule\n' >"$MODE_FILE"
        chmod 600 "$MODE_FILE" 2>/dev/null || :
    fi
    if [ ! -f "$BYPASS_FILE" ]; then
        : >"$BYPASS_FILE"
        chmod 600 "$BYPASS_FILE" 2>/dev/null || :
    fi
}

acquire_lock() {
    ensure_dirs || return 1
    _tries=0
    while [ "$_tries" -lt 40 ]; do
        if mkdir "$LOCK_DIR" 2>/dev/null; then
            printf '%s\n' "$$" >"$LOCK_DIR/pid"
            LOCK_HELD=1
            return 0
        fi
        if [ -f "$LOCK_DIR/pid" ]; then
            _old_pid=$(cat "$LOCK_DIR/pid" 2>/dev/null | tr -dc '0-9')
            if [ -n "$_old_pid" ] && ! kill -0 "$_old_pid" 2>/dev/null; then
                rm -rf "$LOCK_DIR" 2>/dev/null || :
                continue
            fi
        elif [ "$_tries" -ge 10 ]; then
            rm -rf "$LOCK_DIR" 2>/dev/null || :
            continue
        fi
        _tries=$((_tries + 1))
        sleep_short
    done
    return 1
}

release_lock() {
    if [ "${LOCK_HELD:-0}" = "1" ]; then
        rm -f "$LOCK_DIR/pid" 2>/dev/null || :
        rmdir "$LOCK_DIR" 2>/dev/null || rm -rf "$LOCK_DIR" 2>/dev/null || :
        LOCK_HELD=0
    fi
}

ensure_secret() {
    ensure_dirs || return 1
    if [ -s "$SECRET_FILE" ]; then
        _existing=$(tr -dc '0-9a-fA-F' <"$SECRET_FILE" 2>/dev/null)
        if [ "${#_existing}" -ge 16 ]; then
            chmod 600 "$SECRET_FILE" 2>/dev/null || :
            printf '%s' "$_existing"
            return 0
        fi
    fi
    _sec=""
    if [ -x "$BUSYBOX" ]; then
        _sec=$("$BUSYBOX" hexdump -vn16 -e '16/1 "%02x"' /dev/urandom 2>/dev/null)
    fi
    if [ "${#_sec}" -lt 32 ]; then
        _sec=$(od -An -tx1 -N16 /dev/urandom 2>/dev/null | tr -dc '0-9a-f')
    fi
    if [ "${#_sec}" -lt 32 ]; then
        return 1
    fi
    _old_umask=$(umask)
    umask 077
    printf '%s\n' "$_sec" >"$SECRET_FILE.tmp.$$" && mv -f "$SECRET_FILE.tmp.$$" "$SECRET_FILE"
    umask "$_old_umask"
    chmod 600 "$SECRET_FILE" 2>/dev/null || :
    printf '%s' "$_sec"
}

ensure_geodata() {
    ensure_dirs || return 1
    for _geo in geoip.metadb geosite.dat ASN.mmdb; do
        [ -e "$RUNTIME_DIR/$_geo" ] && continue
        for _gdir in "$CLASH_META_GEODATA_DIR" "$CLASH_META_GEODATA_MIRROR_DIR"; do
            if [ -n "$_gdir" ] && [ -f "$_gdir/$_geo" ]; then
                cp -f "$_gdir/$_geo" "$RUNTIME_DIR/$_geo" 2>/dev/null || :
                chmod 600 "$RUNTIME_DIR/$_geo" 2>/dev/null || :
                break
            fi
        done
    done
}

mihomo_pid() {
    [ -f "$PID_FILE" ] || return 1
    _pid=$(tr -dc '0-9' <"$PID_FILE" 2>/dev/null)
    [ -n "$_pid" ] || return 1
    kill -0 "$_pid" 2>/dev/null || return 1
    if [ -r "/proc/$_pid/cmdline" ]; then
        _cmd=$(tr '\0' ' ' <"/proc/$_pid/cmdline" 2>/dev/null)
        case "$_cmd" in
            *mihomo*) ;;
            *) return 1 ;;
        esac
    fi
    printf '%s' "$_pid"
    return 0
}

is_mihomo_running() {
    mihomo_pid >/dev/null 2>&1
}

guard_pid() {
    [ -f "$GUARD_PID_FILE" ] || return 1
    _pid=$(tr -dc '0-9' <"$GUARD_PID_FILE" 2>/dev/null)
    [ -n "$_pid" ] || return 1
    kill -0 "$_pid" 2>/dev/null || return 1
    if [ -r "/proc/$_pid/cmdline" ]; then
        _cmd=$(tr '\0' ' ' <"/proc/$_pid/cmdline" 2>/dev/null)
        case "$_cmd" in
            *tproxy_guard*) ;;
            *) return 1 ;;
        esac
    fi
    printf '%s' "$_pid"
    return 0
}

notify_tile_sync() {
    if [ "${MIHOMO_TPROXY_NO_BROADCAST:-0}" = "1" ]; then
        return 0
    fi
    if command -v am >/dev/null 2>&1; then
        (am broadcast --user 0 --receiver-foreground -f 0x01000020 -a com.chihayasoyo.tproxy.ACTION_SYNC_TILE -n com.chihayasoyo.tproxy/.TileSyncReceiver </dev/null >/dev/null 2>&1 &) 2>/dev/null || :
    fi
}

is_tun_present() {
    "$IP_BIN" link show tun0 >/dev/null 2>&1
}

json_escape() {
    printf '%s' "$1" | run_awk '
        BEGIN { ORS="" }
        {
            s = $0
            gsub(/\\/, "\\\\", s)
            gsub(/"/, "\\\"", s)
            gsub(/\t/, "\\t", s)
            gsub(/\r/, "", s)
            if (NR > 1) printf "\\n"
            printf "%s", s
        }
    '
}

resolve_pkg_uid() {
    _pkg="$1"
    [ -n "$_pkg" ] || return 1
    [ -r "$PACKAGES_LIST" ] || return 1
    run_awk -v p="$_pkg" '$1 == p && $2 ~ /^[0-9]+$/ { print $2; exit }' "$PACKAGES_LIST"
}

is_valid_profile_id() {
    _id="$1"
    [ -n "$_id" ] || return 1
    [ "${#_id}" -le 80 ] || return 1
    case "$_id" in
        .|..|*/*|*\\*) return 1 ;;
    esac
    printf '%s\n' "$_id" | run_awk '/^[A-Za-z0-9._-]+$/ { ok=1 } END { exit(ok ? 0 : 1) }'
}

read_meta_field() {
    _meta="$1"
    _key="$2"
    [ -r "$_meta" ] || return 0
    run_awk -v k="$_key" -v cr="$(printf '\r')" '
        {
            line = $0
            sub(cr "$", "", line)
            if (index(line, k "=") == 1) {
                print substr(line, length(k) + 2)
                exit
            }
        }
    ' "$_meta"
}

write_meta_file() {
    _meta="$1"
    _name="$2"
    _url="$3"
    _updated="$4"
    _userinfo="$5"
    _clean_name=$(printf '%s' "$_name" | tr -d '\r\n')
    _clean_url=$(printf '%s' "$_url" | tr -d '\r\n')
    _clean_updated=$(printf '%s' "$_updated" | tr -dc '0-9')
    [ -n "$_clean_updated" ] || _clean_updated="0"
    _clean_userinfo=$(printf '%s' "$_userinfo" | tr -d '\r\n')
    _old_umask=$(umask)
    umask 077
    {
        printf 'NAME=%s\n' "$_clean_name"
        printf 'URL=%s\n' "$_clean_url"
        printf 'UPDATED_AT=%s\n' "$_clean_updated"
        printf 'USERINFO=%s\n' "$_clean_userinfo"
    } >"${_meta}.tmp.$$" && mv -f "${_meta}.tmp.$$" "$_meta"
    umask "$_old_umask"
    chmod 600 "$_meta" 2>/dev/null || :
}

get_core_version() {
    if [ ! -x "$MIHOMO_BIN" ]; then
        printf 'unknown'
        return 0
    fi
    _sig=$(ls -l "$MIHOMO_BIN" 2>/dev/null | run_awk '{print $5}')
    if [ -r "$CORE_VER_CACHE" ]; then
        _cached_sig=$(read_meta_field "$CORE_VER_CACHE" "SIG")
        _cached_ver=$(read_meta_field "$CORE_VER_CACHE" "VER")
        if [ -n "$_cached_ver" ] && [ "$_cached_sig" = "$_sig" ]; then
            printf '%s' "$_cached_ver"
            return 0
        fi
    fi
    _raw=$("$MIHOMO_BIN" -v 2>/dev/null | head -n 1)
    _ver=$(printf '%s\n' "$_raw" | run_awk '{
        for (i = 1; i <= NF; i++) {
            if ($i ~ /^v[0-9]+\.[0-9]+/) { print $i; exit }
        }
    }')
    [ -n "$_ver" ] || _ver="unknown"
    if [ -d "$STATE_DIR" ]; then
        {
            printf 'SIG=%s\n' "$_sig"
            printf 'VER=%s\n' "$_ver"
        } >"$CORE_VER_CACHE" 2>/dev/null || :
    fi
    printf '%s' "$_ver"
}

count_bypass_packages() {
    if [ ! -r "$BYPASS_FILE" ]; then
        printf '0'
        return 0
    fi
    run_awk '!/^[ \t]*(#|$)/ { c++ } END { print c + 0 }' "$BYPASS_FILE"
}

get_mode() {
    _m=""
    if [ -r "$MODE_FILE" ]; then
        _m=$(tr -d ' \t\r\n' <"$MODE_FILE" 2>/dev/null)
    fi
    case "$_m" in
        rule|global|direct) printf '%s' "$_m" ;;
        *) printf 'rule' ;;
    esac
}
