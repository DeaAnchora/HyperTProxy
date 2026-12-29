# HyperTProxy (`mihomo_tproxy_ksu`)

基于 **Mihomo** 内核的 Android KernelSU 透明代理（`TPROXY`）模块与极简控制中心磁贴面板，当前版本 `v1.0.2`。

通过 Linux 内核原生 Netfilter `iptables` / `ip6tables` `TPROXY` 与策略路由接管流量，**不申请 Android `VpnService`，不创建 `tun0` 虚拟网卡，不监听常见本地代理端口**，配合零常驻后台的控制中心快捷磁贴与本地管理面板，实现接近原生直连的隐匿体验与极低待机功耗。

## 核心特性

- **真·无 VPN 透明代理**：
  - 彻底脱离 Android `VpnService` 与 `tun0` 虚拟网卡，系统网络状态、`/proc/net/dev` 及 `netlink` 路由表均无 VPN 接口痕迹。
  - 合并运行时配置时强制关闭 `tun` 与 `mixed-port` / `port` / `socks-port`（全部设为 `0`），仅保留内核态 `tproxy-port`（`1536`）、本地 DNS（`[::]:1053`）与仅绑定 `127.0.0.1:19097` 且带随机密钥鉴权的本地控制接口，消除本机代理端口扫描指纹。
  - 同时支持 IPv4 与 IPv6（`iptables` + `ip6tables` `mangle` 表），自动放行回环、私网、局域网、组播与广播地址。
- **控制中心快捷磁贴与零常驻管理面板（`HyperTProxy`）**：
  - **点按磁贴**：即时开启或关闭透明代理，并与内核实际运行状态实时同步。
  - **长按磁贴**：进入「透明代理」控制面板，支持导入/添加/刷新/删除订阅、切换 `rule` / `global` / `direct` 模式、按策略组测速与切换节点、管理分应用直连绕过名单。
  - **零常驻后台**：滑掉应用后台不影响内核继续运行，后台不保活、不轮询，待机零额外唤醒。
- **IM 传图/发视频与弱网切网稳态增强（`v1.0.2`）**：
  - **尊重订阅 IPv6 开关**：原订阅关闭 IPv6（`ipv6: false`）或未启用时，合并配置与 `tproxy_rules.sh` 自动跳过并清理 IPv6 TPROXY 规则与策略路由，避免 5G 双栈下把 IPv6 流量送入仅支持 IPv4 的出站节点导致大量 `network is unreachable`。
  - **精准嗅探与保活豁免**：`sniffer` 改为 `HTTP`/`QUIC` 永不覆写目标 IP、仅对非白名单 `TLS 443/8443` 还原 SNI，完整合并保留原订阅 `skip-domain` 与微信/QQ 核心协议及上传域兜底（含 `+.qq.com.cn`、`+.ftn5k.com`），避免纯 IP 上传连接被覆写打散；同时豁免名称含 `保活`/`keepalive` 或 `hidden: true` 的隐藏保活组，不再被省电脚本误改成 `lazy: true` / `600s`。
  - **IM QUIC 优雅回退 TCP 与回环背压**：在 `filter OUTPUT` 链新增 `MIHOMO_QUIC`，仅对微信/QQ/TIM（不含绕过名单）的 `UDP 443` 返回真 `icmp-port-unreachable` 实现毫秒级回退 TCP 443（不碰语音视频通话端口），并设置 `table 2024 window 262144 advmss 1240` 与 `tcp_notsent_lowat=65536` 消除本机回环假进度囤积。
  - **切网 DNS 防僵死**：合并保留原订阅 `dns.proxy-server-nameserver` 与 `dns.nameserver-policy`，并在默认 `nameserver` 与国内兜底加入无状态 UDP DNS（`1.1.1.1` / `223.5.5.5` / `119.29.29.29`），杜绝 5G↔WiFi 切换时纯 DoH 长连接僵死。
- **跨设备与无 `curl` 固件全链路兼容（`v1.0.1`）**：
  - App 调用 Root 自动启用 `su -M`（`--mount-master` 全局挂载命名空间）并辅以 `/data_mirror/data_ce/null/0/...` 兜底，解决 Android 11–17 应用数据隔离导致无法直接读取 Clash Meta 订阅库的问题。
  - 彻底移除对系统 `/system/bin/curl` 的硬依赖：在缺少 `curl` 的固件（如部分联发科平板 ROM）上，本地内核控制（启动探测、崩溃恢复、模式切换、配置热重载）自动回退至 KernelSU `busybox nc`，订阅拉取支持 `curl` → `busybox wget` → App 内 Android 原生 `HttpURLConnection`（完整系统 CA 与 TLS 1.3）三层自动兜底。
- **防断网守护与低功耗调优**：
  - `tproxy_guard.sh` 纯事件等待（零轮询），内核异常退出时第一时间清空 `TPROXY` 防火墙规则回退直连防止断网，并在 120 秒窗口内提供最多 3 次有上限自动拉起。
  - 启动前自动检测 `tun0`，避免与 Clash Meta 等传统 VPN 客户端规则冲突。
  - 配置合并时自动对高频健康检查做节流保护（`lazy: true`、最小 `interval: 600`、`tcp-concurrent: false`、`keep-alive-idle: 600`），降低移动端待机唤醒。

## 技术架构

| 层级 | 组件 | 职责 |
| --- | --- | --- |
| 内核网络栈 | `iptables` / `ip6tables` `mangle` + `TPROXY` + `ip rule`（表 `2024`，优先级 `10000`） | 拦截目标 TCP/UDP 流量与 DNS 请求，按 `fwmark 0x01000000` 透明转发至本机 Mihomo；按 `routing-mark 0x02000000` 与 GID `3005` 防止代理回环；按应用 UID 放行绕过名单 |
| 用户态内核 | KernelSU 托管 `mihomo`（`bin/mihomo`） + `tproxy_guard.sh` | 用户态处理分流、DNS 与代理出站；无需加载任何内核模块（`.ko`）；异常退出自动清理规则保护联网 |
| 控制协议层 | `tproxy_ctl.sh` + `config_merge.sh` + `common.sh` | 单行 JSON 控制协议、文件锁并发保护、配置安全合并与 `mihomo -t` 预校验、无 `curl` HTTP/HTTPS 兼容层 |
| 客户端 UI | `HyperTProxy`（`com.chihayasoyo.tproxy`） | `TileService` 控制中心磁贴、`MainActivity` 节点与订阅管理面板、`TileSyncReceiver` 零唤醒状态同步 |

### 实机验证环境

| 设备 | 系统 | Android | 验证状态 |
| --- | --- | --- | --- |
| Xiaomi 17 Pro Max (`popsicle`) | HyperOS 4（`OS4.0.8.0.XPBCNXM`） | 17 | 全链路通过（含开机自启、热重载与低功耗复测） |
| Xiaomi KPad (`turner`) | HyperOS 4 | 17 | 全链路通过（无 `/system/bin/curl` 环境、`su -M` 导入、原生 HTTPS 兜底与 IPv4/IPv6 TPROXY） |

## 运行环境要求

- 已获取 Root 权限（推荐 **KernelSU**，需含 `/data/adb/ksu/bin/busybox`）
- ARM64 设备，Android 14（API 34）及以上
- 内核支持 Netfilter `TPROXY`、`MARK`、`owner`、`socket` 扩展与策略路由（`ip rule`）

## 安装与使用

1. 从 [Releases](https://github.com/DeaAnchora/HyperTProxy/releases) 下载 `mihomo_tproxy_ksu-v1.0.2.zip`（已内嵌配套 App，也可单独下载 `HyperTProxy-v1.0.2.apk`）。
2. 在 **KernelSU 管理器 → 模块** 中刷入 `mihomo_tproxy_ksu-v1.0.2.zip` 并**重启设备**（安装脚本会自动安装配套的「透明代理」App；若未自动安装，可手动安装 `HyperTProxy-v1.0.2.apk`）。
3. 打开 **KernelSU 管理器 → 超级用户**，为 **「透明代理」（`com.chihayasoyo.tproxy`）** 授予 Root 权限。
4. 下拉系统控制中心 → 编辑快捷开关 → 添加 **「透明代理」** 磁贴。
5. **长按磁贴**（或从桌面打开「透明代理」）进入管理面板：
   - 若本机已安装 Clash Meta for Android，可点击 **「从 Clash Meta 导入」** 一键同步现有订阅与流量信息；
   - 或点击 **「添加订阅」** 输入自定义订阅名称与 `http://` / `https://` 链接自动拉取并校验。
6. 若此前开着 Clash Meta 等 VPN 客户端，请先关闭其 VPN 开关，再**点按「透明代理」磁贴**即可开启透明代理。

### 重要边界说明

- 本模块仅消除本机 `VpnService`、`tun0` 网卡与本地代理端口指纹，**无法改变出口 IP 本身的归属地与机房属性**。对于依赖本地运营商 IP 的银行或政务软件，请在面板中将其加入 **「分应用绕过」** 名单或保持 `rule` 模式直连。
- 启动透明代理前请确保未同时开启其他基于 `tun0` 的 VPN 软件。

## 数据目录与配置位置

- 模块目录：`/data/adb/modules/mihomo_tproxy_ksu/`
- 持久化数据目录（权限 `0700`）：`/data/adb/mihomo_tproxy/`
  - `profiles/<id>/raw.yaml`、`meta.env`：订阅原始配置与元数据
  - `runtime/config.yaml`、`geoip.metadb`、`geosite.dat`、`ASN.mmdb`：运行时合并配置与地理数据库
  - `state/`：API 随机密钥、当前模式、启用订阅、开机自启开关与分应用绕过名单
  - `logs/`：`mihomo.log` 与配置校验日志 `validate.log`

## 从源码构建与测试

### 前置依赖

- JDK 17（`JAVA_HOME`）
- Android SDK 35（`ANDROID_HOME`）
- Python 3.10+
- 自行下载对应架构的 `mihomo` Android ARM64 二进制并放置于 `prebuilt/mihomo`（因单文件约 70 MB，未纳入 Git 历史；请从 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo/releases) 获取）

### 编译 App 与运行单元测试

```powershell
.\gradlew.bat test assembleRelease --console=plain
```

生产签名可通过用户 Gradle 属性 `TPROXY_STORE_FILE`、`TPROXY_STORE_PASSWORD`、`TPROXY_KEY_ALIAS`、`TPROXY_KEY_PASSWORD` 配置；未配置时使用本地调试签名。

### 打包 KernelSU 模块与运行回归测试

```powershell
# 生成 dist/mihomo_tproxy_ksu-v1.0.2.zip 与 dist/HyperTProxy-v1.0.2.apk
python .\build_package.py

# 运行 Shell 协议、配置合并、无 curl 回退与产物一致性回归测试（23 项）
python -m unittest discover -s ksu_module\tests -p "test_*.py" -v
```

## 卸载与回滚

1. 先点按「透明代理」磁贴关闭代理（清理全部 `TPROXY` 规则并恢复直连）。
2. 在 KernelSU 管理器中卸载 `Mihomo 透明代理 (TPROXY)` 模块并重启设备。
3. 如不再保留配置，可卸载「透明代理」App 并按需清理 `/data/adb/mihomo_tproxy/`。

## 开源许可

[DeaAnchora/HyperTProxy](https://github.com/DeaAnchora/HyperTProxy) · [MIT License](LICENSE)。

代理内核采用开源项目 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)（GPL-3.0），Release 附件中随模块打包的 `mihomo` 二进制遵循其上游许可协议。
