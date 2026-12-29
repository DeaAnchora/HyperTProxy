#!/system/bin/sh
# KernelSU installer script for mihomo_tproxy_ksu

DATA_DIR=/data/adb/mihomo_tproxy
mkdir -p "$DATA_DIR/profiles" "$DATA_DIR/runtime" "$DATA_DIR/state" "$DATA_DIR/logs" "$MODPATH/bin" || abort "无法创建数据目录"

set_perm "$DATA_DIR" 0 0 0700
set_perm "$DATA_DIR/profiles" 0 0 0700
set_perm "$DATA_DIR/runtime" 0 0 0700
set_perm "$DATA_DIR/state" 0 0 0700
set_perm "$DATA_DIR/logs" 0 0 0700

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin" 0 0 0755
for script in "$MODPATH"/*.sh "$MODPATH"/bin/*.sh; do
    [ -f "$script" ] && set_perm "$script" 0 0 0755
done
[ -f "$MODPATH/bin/mihomo" ] && set_perm "$MODPATH/bin/mihomo" 0 0 0755
[ -f "$MODPATH/bin/hyper_tproxy_app.apk" ] && set_perm "$MODPATH/bin/hyper_tproxy_app.apk" 0 0 0644

# Pre-initialize API secret and copy geodata if present
(
    MODDIR="$MODPATH"
    . "$MODPATH/bin/common.sh"
    ensure_dirs
    ensure_secret >/dev/null 2>&1 || :
    ensure_geodata
) || ui_print "初始化运行时目录时出现轻微警告，将在首次启动时重试"

if [ -f "$MODPATH/bin/hyper_tproxy_app.apk" ] && command -v pm >/dev/null 2>&1 && [ "$(getprop sys.boot_completed)" = "1" ]; then
    ui_print "正在安装/更新「透明代理」控制中心磁贴与面板应用…"
    if pm install -r "$MODPATH/bin/hyper_tproxy_app.apk" >/dev/null 2>&1; then
        ui_print "配套应用已安装：下拉控制中心编辑添加「透明代理」磁贴"
    else
        tmp_apk=/data/local/tmp/hyper_tproxy_install.apk
        cp -f "$MODPATH/bin/hyper_tproxy_app.apk" "$tmp_apk" && chmod 644 "$tmp_apk"
        if pm install -r "$tmp_apk" >/dev/null 2>&1; then
            ui_print "配套应用已安装：下拉控制中心编辑添加「透明代理」磁贴"
        else
            ui_print "配套应用自动安装未完成，将在开机后自动重试或可手动安装 bin/hyper_tproxy_app.apk"
        fi
        rm -f "$tmp_apk"
    fi
fi

# Allow zero-wakelock TileSyncReceiver broadcasts to penetrate HyperOS/Doze freezing
if command -v pm >/dev/null 2>&1 && [ "$(getprop sys.boot_completed)" = "1" ] && pm path com.chihayasoyo.tproxy >/dev/null 2>&1; then
    dumpsys deviceidle whitelist +com.chihayasoyo.tproxy >/dev/null 2>&1 || :
    cmd appops set com.chihayasoyo.tproxy RUN_IN_BACKGROUND allow >/dev/null 2>&1 || :
fi

ui_print "Mihomo 透明代理 (TPROXY) 模块安装完成"
ui_print "提示：点按磁贴开关透明代理，长按磁贴进入面板导入/刷新订阅与切换节点"
