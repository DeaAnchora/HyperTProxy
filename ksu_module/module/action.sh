#!/system/bin/sh
# KernelSU Manager Action button: toggle TPROXY transparent proxy
MODDIR=${0%/*}
CTL="$MODDIR/bin/tproxy_ctl.sh"

echo "正在切换 Mihomo 透明代理状态…"
OUT=$(/system/bin/sh "$CTL" toggle)
RC=$?
echo "$OUT"
exit "$RC"
