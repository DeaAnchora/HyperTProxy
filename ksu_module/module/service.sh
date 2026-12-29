#!/system/bin/sh
# Boot-time service for mihomo_tproxy_ksu
MODDIR=${0%/*}

(
    until [ "$(getprop sys.boot_completed)" = "1" ]; do
        sleep 3
    done

    # Ensure companion app is installed if module was flashed before boot
    if [ -f "$MODDIR/bin/hyper_tproxy_app.apk" ] && command -v pm >/dev/null 2>&1; then
        if ! pm path com.chihayasoyo.tproxy >/dev/null 2>&1; then
            tmp_apk=/data/local/tmp/hyper_tproxy_boot_install.apk
            cp -f "$MODDIR/bin/hyper_tproxy_app.apk" "$tmp_apk" 2>/dev/null && chmod 644 "$tmp_apk" 2>/dev/null
            pm install -r "$tmp_apk" >/dev/null 2>&1 || :
            rm -f "$tmp_apk" 2>/dev/null || :
        fi
    fi

    # Allow zero-wakelock TileSyncReceiver broadcasts to penetrate HyperOS/Doze freezing
    if command -v pm >/dev/null 2>&1 && pm path com.chihayasoyo.tproxy >/dev/null 2>&1; then
        dumpsys deviceidle whitelist +com.chihayasoyo.tproxy >/dev/null 2>&1 || :
        cmd appops set com.chihayasoyo.tproxy RUN_IN_BACKGROUND allow >/dev/null 2>&1 || :
    fi

    AUTOSTART_FILE="/data/adb/mihomo_tproxy/state/autostart"
    if [ -r "$AUTOSTART_FILE" ] && [ "$(tr -d ' \t\r\n' <"$AUTOSTART_FILE" 2>/dev/null)" = "1" ]; then
        sleep 3
        /system/bin/sh "$MODDIR/bin/tproxy_ctl.sh" start >/dev/null 2>&1 || :
    fi
) </dev/null >/dev/null 2>&1 &
