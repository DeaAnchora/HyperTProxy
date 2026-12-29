#!/system/bin/sh
# Manage iptables / ip6tables / ip-rule TPROXY transparent proxy rules
# Usage: tproxy_rules.sh <apply|clear|status>

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/common.sh"

IPT="$IPTABLES_BIN -w 5"
IP6T="$IP6TABLES_BIN -w 5"

clear_rules() {
    # Detach IPv4 jumps first for instant direct traffic restoration
    while $IPT -t mangle -D PREROUTING -j MIHOMO_EXTERNAL 2>/dev/null; do :; done
    while $IPT -t mangle -D OUTPUT -j MIHOMO_LOCAL 2>/dev/null; do :; done
    while $IPT -t nat -D OUTPUT -j MIHOMO_DNS 2>/dev/null; do :; done

    for chain in MIHOMO_EXTERNAL MIHOMO_LOCAL MIHOMO_DIVERT; do
        $IPT -t mangle -F "$chain" 2>/dev/null || :
        $IPT -t mangle -X "$chain" 2>/dev/null || :
    done
    $IPT -t nat -F MIHOMO_DNS 2>/dev/null || :
    $IPT -t nat -X MIHOMO_DNS 2>/dev/null || :

    # Detach IPv6 jumps (best-effort)
    while $IP6T -t mangle -D PREROUTING -j MIHOMO_EXTERNAL 2>/dev/null; do :; done
    while $IP6T -t mangle -D OUTPUT -j MIHOMO_LOCAL 2>/dev/null; do :; done
    while $IP6T -t nat -D OUTPUT -j MIHOMO_DNS 2>/dev/null; do :; done

    for chain in MIHOMO_EXTERNAL MIHOMO_LOCAL MIHOMO_DIVERT; do
        $IP6T -t mangle -F "$chain" 2>/dev/null || :
        $IP6T -t mangle -X "$chain" 2>/dev/null || :
    done
    $IP6T -t nat -F MIHOMO_DNS 2>/dev/null || :
    $IP6T -t nat -X MIHOMO_DNS 2>/dev/null || :

    # Policy routing cleanup
    while "$IP_BIN" rule del fwmark "$TPROXY_MARK/$TPROXY_MASK" pref "$RULE_PREF" lookup "$ROUTE_TABLE" 2>/dev/null; do :; done
    while "$IP_BIN" -6 rule del fwmark "$TPROXY_MARK/$TPROXY_MASK" pref "$RULE_PREF" lookup "$ROUTE_TABLE" 2>/dev/null; do :; done
    "$IP_BIN" route flush table "$ROUTE_TABLE" 2>/dev/null || :
    "$IP_BIN" -6 route flush table "$ROUTE_TABLE" 2>/dev/null || :
}

collect_bypass_uids() {
    [ -r "$BYPASS_FILE" ] || return 0
    while IFS= read -r _pkg || [ -n "$_pkg" ]; do
        _pkg=$(printf '%s' "$_pkg" | tr -d ' \t\r')
        case "$_pkg" in
            ""|\#*) continue ;;
        esac
        _uid=$(resolve_pkg_uid "$_pkg")
        if [ -n "$_uid" ]; then
            printf '%s\n' "$_uid"
        fi
    done <"$BYPASS_FILE" | sort -u
}

apply_ipv4() {
    "$IP_BIN" route replace local default dev lo table "$ROUTE_TABLE" || return 1
    "$IP_BIN" rule add fwmark "$TPROXY_MARK/$TPROXY_MASK" pref "$RULE_PREF" lookup "$ROUTE_TABLE" || return 1

    # mangle MIHOMO_DIVERT
    $IPT -t mangle -N MIHOMO_DIVERT || return 1
    $IPT -t mangle -A MIHOMO_DIVERT -j MARK --set-xmark "$TPROXY_MARK/$TPROXY_MASK" || return 1
    $IPT -t mangle -A MIHOMO_DIVERT -j ACCEPT || return 1

    # mangle MIHOMO_EXTERNAL
    $IPT -t mangle -N MIHOMO_EXTERNAL || return 1
    $IPT -t mangle -A MIHOMO_EXTERNAL -i lo -p tcp -m socket --transparent -j MIHOMO_DIVERT || return 1
    $IPT -t mangle -A MIHOMO_EXTERNAL ! -i lo -p tcp --dport "$TPROXY_PORT" -j DROP || return 1
    $IPT -t mangle -A MIHOMO_EXTERNAL ! -i lo -p udp --dport "$TPROXY_PORT" -j DROP || return 1
    $IPT -t mangle -A MIHOMO_EXTERNAL ! -i lo -p tcp --dport "$DNS_PORT" -j DROP || return 1
    $IPT -t mangle -A MIHOMO_EXTERNAL ! -i lo -p udp --dport "$DNS_PORT" -j DROP || return 1
    $IPT -t mangle -A MIHOMO_EXTERNAL -i lo -m mark --mark "$TPROXY_MARK/$TPROXY_MASK" -p tcp -j TPROXY --on-port "$TPROXY_PORT" --tproxy-mark "$TPROXY_MARK/$TPROXY_MASK" || return 1
    $IPT -t mangle -A MIHOMO_EXTERNAL -i lo -m mark --mark "$TPROXY_MARK/$TPROXY_MASK" -p udp -j TPROXY --on-port "$TPROXY_PORT" --tproxy-mark "$TPROXY_MARK/$TPROXY_MASK" || return 1

    # mangle MIHOMO_LOCAL
    # Clear TPROXY_MARK on local-bound replies (Android tcp_fwmark_accept=1 copies TPROXY_MARK onto SYN-ACKs)
    $IPT -t mangle -N MIHOMO_LOCAL || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -o lo -j MARK --set-xmark "0x0/$TPROXY_MASK" || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -o lo -j RETURN || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -m owner --gid-owner "$MIHOMO_GID" -j MARK --set-xmark "0x0/$TPROXY_MASK" || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -m owner --gid-owner "$MIHOMO_GID" -j RETURN || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -m mark --mark "$BYPASS_MARK/$BYPASS_MASK" -j MARK --set-xmark "0x0/$TPROXY_MASK" || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -m mark --mark "$BYPASS_MARK/$BYPASS_MASK" -j RETURN || return 1
    # Bypass Android netd explicitlySelected (VoLTE/IMS, MMS, DoT/captive probes), protectedFromVpn, and AID_RADIO (1001)
    $IPT -t mangle -A MIHOMO_LOCAL -m mark --mark 0x10000/0x10000 -j RETURN || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -m mark --mark 0x20000/0x20000 -j RETURN || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -m owner --uid-owner 1001 -j RETURN || return 1

    for _uid in $BYPASS_UIDS; do
        $IPT -t mangle -A MIHOMO_LOCAL -m owner --uid-owner "$_uid" -j RETURN || return 1
    done

    for _cidr in \
        0.0.0.0/8 \
        10.0.0.0/8 \
        100.64.0.0/10 \
        127.0.0.0/8 \
        169.254.0.0/16 \
        172.16.0.0/12 \
        192.168.0.0/16 \
        224.0.0.0/4 \
        240.0.0.0/4; do
        $IPT -t mangle -A MIHOMO_LOCAL -d "$_cidr" -j RETURN || return 1
    done

    $IPT -t mangle -A MIHOMO_LOCAL -p udp --dport 53 -j RETURN || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -p tcp --dport 53 -j RETURN || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -p tcp -j MARK --set-xmark "$TPROXY_MARK/$TPROXY_MASK" || return 1
    $IPT -t mangle -A MIHOMO_LOCAL -p udp -j MARK --set-xmark "$TPROXY_MARK/$TPROXY_MASK" || return 1

    # nat MIHOMO_DNS
    $IPT -t nat -N MIHOMO_DNS || return 1
    $IPT -t nat -A MIHOMO_DNS -m owner --gid-owner "$MIHOMO_GID" -j RETURN || return 1
    $IPT -t nat -A MIHOMO_DNS -m mark --mark "$BYPASS_MARK/$BYPASS_MASK" -j RETURN || return 1
    $IPT -t nat -A MIHOMO_DNS -m mark --mark 0x10000/0x10000 -j RETURN || return 1
    $IPT -t nat -A MIHOMO_DNS -m mark --mark 0x20000/0x20000 -j RETURN || return 1
    $IPT -t nat -A MIHOMO_DNS -m owner --uid-owner 1001 -j RETURN || return 1
    for _uid in $BYPASS_UIDS; do
        $IPT -t nat -A MIHOMO_DNS -m owner --uid-owner "$_uid" -j RETURN || return 1
    done
    $IPT -t nat -A MIHOMO_DNS -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT" || return 1
    $IPT -t nat -A MIHOMO_DNS -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT" || return 1

    # Attach chains atomically at the end
    $IPT -t mangle -I PREROUTING 1 -j MIHOMO_EXTERNAL || return 1
    $IPT -t mangle -A OUTPUT -j MIHOMO_LOCAL || return 1
    $IPT -t nat -A OUTPUT -j MIHOMO_DNS || return 1
    return 0
}

apply_ipv6_best_effort() {
    [ -x "$IP6TABLES_BIN" ] || return 0
    "$IP_BIN" -6 route replace local default dev lo table "$ROUTE_TABLE" 2>/dev/null || return 0
    "$IP_BIN" -6 rule add fwmark "$TPROXY_MARK/$TPROXY_MASK" pref "$RULE_PREF" lookup "$ROUTE_TABLE" 2>/dev/null || return 0

    # Attempt IPv6 nat MIHOMO_DNS first so mangle port-53 RETURN stays symmetric with ip6table_nat availability
    _v6_nat_dns=0
    if $IP6T -t nat -N MIHOMO_DNS 2>/dev/null; then
        _v6_nat_ok=1
        $IP6T -t nat -A MIHOMO_DNS -m owner --gid-owner "$MIHOMO_GID" -j RETURN 2>/dev/null || _v6_nat_ok=0
        $IP6T -t nat -A MIHOMO_DNS -m mark --mark "$BYPASS_MARK/$BYPASS_MASK" -j RETURN 2>/dev/null || _v6_nat_ok=0
        $IP6T -t nat -A MIHOMO_DNS -m mark --mark 0x10000/0x10000 -j RETURN 2>/dev/null || _v6_nat_ok=0
        $IP6T -t nat -A MIHOMO_DNS -m mark --mark 0x20000/0x20000 -j RETURN 2>/dev/null || _v6_nat_ok=0
        $IP6T -t nat -A MIHOMO_DNS -m owner --uid-owner 1001 -j RETURN 2>/dev/null || _v6_nat_ok=0
        for _uid in $BYPASS_UIDS; do
            $IP6T -t nat -A MIHOMO_DNS -m owner --uid-owner "$_uid" -j RETURN 2>/dev/null || _v6_nat_ok=0
        done
        if [ "$_v6_nat_ok" -eq 1 ] &&
           $IP6T -t nat -A MIHOMO_DNS -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT" 2>/dev/null &&
           $IP6T -t nat -A MIHOMO_DNS -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT" 2>/dev/null &&
           $IP6T -t nat -A OUTPUT -j MIHOMO_DNS 2>/dev/null; then
            _v6_nat_dns=1
        else
            while $IP6T -t nat -D OUTPUT -j MIHOMO_DNS 2>/dev/null; do :; done
            $IP6T -t nat -F MIHOMO_DNS 2>/dev/null || :
            $IP6T -t nat -X MIHOMO_DNS 2>/dev/null || :
        fi
    fi

    (
        $IP6T -t mangle -N MIHOMO_DIVERT &&
        $IP6T -t mangle -A MIHOMO_DIVERT -j MARK --set-xmark "$TPROXY_MARK/$TPROXY_MASK" &&
        $IP6T -t mangle -A MIHOMO_DIVERT -j ACCEPT &&

        $IP6T -t mangle -N MIHOMO_EXTERNAL &&
        $IP6T -t mangle -A MIHOMO_EXTERNAL -i lo -p tcp -m socket --transparent -j MIHOMO_DIVERT &&
        $IP6T -t mangle -A MIHOMO_EXTERNAL ! -i lo -p tcp --dport "$TPROXY_PORT" -j DROP &&
        $IP6T -t mangle -A MIHOMO_EXTERNAL ! -i lo -p udp --dport "$TPROXY_PORT" -j DROP &&
        $IP6T -t mangle -A MIHOMO_EXTERNAL ! -i lo -p tcp --dport "$DNS_PORT" -j DROP &&
        $IP6T -t mangle -A MIHOMO_EXTERNAL ! -i lo -p udp --dport "$DNS_PORT" -j DROP &&
        $IP6T -t mangle -A MIHOMO_EXTERNAL -i lo -m mark --mark "$TPROXY_MARK/$TPROXY_MASK" -p tcp -j TPROXY --on-port "$TPROXY_PORT" --tproxy-mark "$TPROXY_MARK/$TPROXY_MASK" &&
        $IP6T -t mangle -A MIHOMO_EXTERNAL -i lo -m mark --mark "$TPROXY_MARK/$TPROXY_MASK" -p udp -j TPROXY --on-port "$TPROXY_PORT" --tproxy-mark "$TPROXY_MARK/$TPROXY_MASK" &&

        $IP6T -t mangle -N MIHOMO_LOCAL &&
        $IP6T -t mangle -A MIHOMO_LOCAL -o lo -j MARK --set-xmark "0x0/$TPROXY_MASK" &&
        $IP6T -t mangle -A MIHOMO_LOCAL -o lo -j RETURN &&
        $IP6T -t mangle -A MIHOMO_LOCAL -m owner --gid-owner "$MIHOMO_GID" -j MARK --set-xmark "0x0/$TPROXY_MASK" &&
        $IP6T -t mangle -A MIHOMO_LOCAL -m owner --gid-owner "$MIHOMO_GID" -j RETURN &&
        $IP6T -t mangle -A MIHOMO_LOCAL -m mark --mark "$BYPASS_MARK/$BYPASS_MASK" -j MARK --set-xmark "0x0/$TPROXY_MASK" &&
        $IP6T -t mangle -A MIHOMO_LOCAL -m mark --mark "$BYPASS_MARK/$BYPASS_MASK" -j RETURN &&
        $IP6T -t mangle -A MIHOMO_LOCAL -m mark --mark 0x10000/0x10000 -j RETURN &&
        $IP6T -t mangle -A MIHOMO_LOCAL -m mark --mark 0x20000/0x20000 -j RETURN &&
        $IP6T -t mangle -A MIHOMO_LOCAL -m owner --uid-owner 1001 -j RETURN
    ) 2>/dev/null || {
        while $IP6T -t mangle -D PREROUTING -j MIHOMO_EXTERNAL 2>/dev/null; do :; done
        while $IP6T -t mangle -D OUTPUT -j MIHOMO_LOCAL 2>/dev/null; do :; done
        while $IP6T -t nat -D OUTPUT -j MIHOMO_DNS 2>/dev/null; do :; done
        for chain in MIHOMO_EXTERNAL MIHOMO_LOCAL MIHOMO_DIVERT; do
            $IP6T -t mangle -F "$chain" 2>/dev/null || :
            $IP6T -t mangle -X "$chain" 2>/dev/null || :
        done
        $IP6T -t nat -F MIHOMO_DNS 2>/dev/null || :
        $IP6T -t nat -X MIHOMO_DNS 2>/dev/null || :
        while "$IP_BIN" -6 rule del fwmark "$TPROXY_MARK/$TPROXY_MASK" pref "$RULE_PREF" lookup "$ROUTE_TABLE" 2>/dev/null; do :; done
        "$IP_BIN" -6 route flush table "$ROUTE_TABLE" 2>/dev/null || :
        return 0
    }

    for _uid in $BYPASS_UIDS; do
        $IP6T -t mangle -A MIHOMO_LOCAL -m owner --uid-owner "$_uid" -j RETURN 2>/dev/null || :
    done
    for _cidr6 in ::1/128 fe80::/10 fc00::/7 ff00::/8 ::ffff:0:0/96; do
        $IP6T -t mangle -A MIHOMO_LOCAL -d "$_cidr6" -j RETURN 2>/dev/null || :
    done
    # Only skip TPROXY marking for IPv6 port 53 when ip6table_nat MIHOMO_DNS is active
    if [ "$_v6_nat_dns" -eq 1 ]; then
        $IP6T -t mangle -A MIHOMO_LOCAL -p udp --dport 53 -j RETURN 2>/dev/null || :
        $IP6T -t mangle -A MIHOMO_LOCAL -p tcp --dport 53 -j RETURN 2>/dev/null || :
    fi
    $IP6T -t mangle -A MIHOMO_LOCAL -p tcp -j MARK --set-xmark "$TPROXY_MARK/$TPROXY_MASK" 2>/dev/null || :
    $IP6T -t mangle -A MIHOMO_LOCAL -p udp -j MARK --set-xmark "$TPROXY_MARK/$TPROXY_MASK" 2>/dev/null || :

    $IP6T -t mangle -I PREROUTING 1 -j MIHOMO_EXTERNAL 2>/dev/null || :
    $IP6T -t mangle -A OUTPUT -j MIHOMO_LOCAL 2>/dev/null || :
    return 0
}

check_status() {
    $IPT -t mangle -C OUTPUT -j MIHOMO_LOCAL >/dev/null 2>&1 || return 1
    $IPT -t mangle -C PREROUTING -j MIHOMO_EXTERNAL >/dev/null 2>&1 || return 1
    "$IP_BIN" rule show 2>/dev/null | run_awk -v tbl="$ROUTE_TABLE" 'index($0, "lookup " tbl) > 0 { found=1 } END { exit(found ? 0 : 1) }'
}

case "${1:-}" in
    apply)
        clear_rules
        BYPASS_UIDS=$(collect_bypass_uids)
        if ! apply_ipv4; then
            clear_rules
            exit 1
        fi
        apply_ipv6_best_effort
        exit 0
        ;;
    clear)
        clear_rules
        exit 0
        ;;
    status)
        check_status
        exit $?
        ;;
    *)
        echo "Usage: tproxy_rules.sh <apply|clear|status>" >&2
        exit 1
        ;;
esac
