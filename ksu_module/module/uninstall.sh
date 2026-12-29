#!/system/bin/sh
# Clean teardown when mihomo_tproxy_ksu is uninstalled
MODDIR=${0%/*}

if [ -f "$MODDIR/bin/tproxy_ctl.sh" ]; then
    /system/bin/sh "$MODDIR/bin/tproxy_ctl.sh" stop >/dev/null 2>&1 || :
fi

if [ -f "$MODDIR/bin/tproxy_rules.sh" ]; then
    /system/bin/sh "$MODDIR/bin/tproxy_rules.sh" clear >/dev/null 2>&1 || :
fi

rm -rf /data/adb/mihomo_tproxy/runtime /data/adb/mihomo_tproxy/state/mihomo.pid /data/adb/mihomo_tproxy/state/guard.pid /data/adb/mihomo_tproxy/state/stopping /data/adb/mihomo_tproxy/state/autostart /data/adb/mihomo_tproxy/state/ctl.lock 2>/dev/null || :
