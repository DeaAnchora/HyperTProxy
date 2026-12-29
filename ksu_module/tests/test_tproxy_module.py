from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
MODULE_DIR = ROOT / "ksu_module" / "module"
DIST_ZIP = ROOT / "dist" / "mihomo_tproxy_ksu-v1.0.2.zip"
DIST_APK = ROOT / "dist" / "HyperTProxy-v1.0.2.apk"

SH_CANDIDATES = (
    r"C:\Program Files\Git\bin\sh.exe",
    r"C:\Program Files\Git\usr\bin\sh.exe",
)


def find_posix_sh() -> str | None:
    for candidate in SH_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return shutil.which("sh")


def to_posix_path(path: Path) -> str:
    s = str(path.resolve())
    if len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return f"/{drive}{rest}"
    return s.replace("\\", "/")


class TestTProxyModuleStaticAndScripts(unittest.TestCase):
    def test_all_shell_scripts_and_prop_strict_lf_no_bom_no_secrets(self) -> None:
        text_files = [
            MODULE_DIR / "module.prop",
            MODULE_DIR / "customize.sh",
            MODULE_DIR / "service.sh",
            MODULE_DIR / "uninstall.sh",
            MODULE_DIR / "action.sh",
            MODULE_DIR / "bin" / "common.sh",
            MODULE_DIR / "bin" / "config_merge.sh",
            MODULE_DIR / "bin" / "tproxy_rules.sh",
            MODULE_DIR / "bin" / "tproxy_guard.sh",
            MODULE_DIR / "bin" / "tproxy_ctl.sh",
        ]
        for path in text_files:
            self.assertTrue(path.is_file(), f"Missing {path}")
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {path}")
            self.assertNotIn(b"\r", raw, f"CR/CRLF found in {path}")
            content = raw.decode("utf-8")
            if path.suffix == ".sh":
                self.assertTrue(content.startswith("#!/system/bin/sh\n"), f"Bad shebang in {path}")
            # Never embed real subscription tokens or hardcoded secrets
            self.assertNotIn("Authorization: Bearer hard", content)

    def test_module_prop_metadata(self) -> None:
        prop = (MODULE_DIR / "module.prop").read_text(encoding="utf-8")
        kv = dict(line.split("=", 1) for line in prop.splitlines() if "=" in line)
        self.assertEqual(kv["id"], "mihomo_tproxy_ksu")
        self.assertEqual(kv["version"], "v1.0.2")
        self.assertEqual(kv["versionCode"], "102")
        self.assertEqual(kv["author"], "chihayasoyo")
        self.assertIn("TPROXY", kv["description"])

    def test_tproxy_rules_script_contains_required_chains_and_constants(self) -> None:
        common = (MODULE_DIR / "bin" / "common.sh").read_text(encoding="utf-8")
        rules = (MODULE_DIR / "bin" / "tproxy_rules.sh").read_text(encoding="utf-8")
        for token in (
            "TPROXY_PORT=1536",
            "DNS_PORT=1053",
            "API_PORT=19097",
            "MIHOMO_GID=3005",
            'TPROXY_MARK="0x01000000"',
            'BYPASS_MARK="0x02000000"',
            "BYPASS_MARK_DEC=33554432",
            "ROUTE_TABLE=2024",
            "RULE_PREF=10000",
            'GUARD_PID_FILE="$STATE_DIR/guard.pid"',
            'STOP_FLAG_FILE="$STATE_DIR/stopping"',
            "guard_pid()",
            "notify_tile_sync()",
            "MIHOMO_TPROXY_NO_BROADCAST",
            "--receiver-foreground",
            "-f 0x01000020",
            "com.chihayasoyo.tproxy.ACTION_SYNC_TILE",
            "com.chihayasoyo.tproxy/.TileSyncReceiver",
            "has_curl()",
            "mihomo_local_http()",
            "http_download_sub()",
            "/data_mirror/data_ce/null/0/com.github.metacubex.clash.meta/files/clash",
        ):
            self.assertIn(token, common)
        self.assertNotIn("printf '/system/bin/curl'", common)

        for token in (
            "MIHOMO_DIVERT",
            "MIHOMO_EXTERNAL",
            "MIHOMO_LOCAL",
            "MIHOMO_DNS",
            "MIHOMO_QUIC",
            "collect_quic_reject_uids()",
            "com.tencent.mobileqq",
            "com.tencent.tim",
            "com.tencent.mm",
            "icmp-port-unreachable",
            "icmp6-port-unreachable",
            "-m socket --transparent",
            '--on-port "$TPROXY_PORT"',
            "--tproxy-mark",
            "--gid-owner",
            "--uid-owner",
            "-m mark --mark 0x10000/0x10000 -j RETURN",
            "-m mark --mark 0x20000/0x20000 -j RETURN",
            "-m owner --uid-owner 1001 -j RETURN",
            '! -i lo -p tcp --dport "$TPROXY_PORT" -j DROP',
            '! -i lo -p udp --dport "$TPROXY_PORT" -j DROP',
            '! -i lo -p tcp --dport "$DNS_PORT" -j DROP',
            '! -i lo -p udp --dport "$DNS_PORT" -j DROP',
            "REDIRECT --to-ports",
            "-w 5",
            "-t mangle -C OUTPUT -j MIHOMO_LOCAL",
            "-t mangle -C PREROUTING -j MIHOMO_EXTERNAL",
            "is_runtime_ipv6_enabled()",
        ):
            self.assertIn(token, rules)
        self.assertNotIn("multiport", rules)

        ctl = (MODULE_DIR / "bin" / "tproxy_ctl.sh").read_text(encoding="utf-8")
        for token in (
            "notify_tile_sync",
            "tproxy_guard.sh",
            "STOP_FLAG_FILE",
            "GUARD_PID_FILE",
            'is_mihomo_running && "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" status',
            "mihomo_local_http",
            "http_download_sub",
            "cmd_install_raw()",
            "cmd_get_profile_url()",
        ):
            self.assertIn(token, ctl)
        self.assertNotIn('"$CURL_BIN"', ctl)

        guard = (MODULE_DIR / "bin" / "tproxy_guard.sh").read_text(encoding="utf-8")
        self.assertIn("mihomo_local_http", guard)
        self.assertNotIn('"$CURL_BIN"', guard)

        for installer_name in ("customize.sh", "service.sh"):
            installer = (MODULE_DIR / installer_name).read_text(encoding="utf-8")
            self.assertIn("dumpsys deviceidle whitelist +com.chihayasoyo.tproxy", installer)
            self.assertIn("cmd appops set com.chihayasoyo.tproxy RUN_IN_BACKGROUND allow", installer)

        uninstall = (MODULE_DIR / "uninstall.sh").read_text(encoding="utf-8")
        self.assertIn("guard.pid", uninstall)
        self.assertIn("stopping", uninstall)

    def test_shell_syntax_check_with_posix_sh(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")
        for script in sorted(MODULE_DIR.rglob("*.sh")):
            proc = subprocess.run(
                [sh, "-n", to_posix_path(script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"Syntax error in {script}: {proc.stderr}")

    def test_config_merge_strips_conflicting_keys_bom_crlf_and_preserves_body(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        sample_raw = (
            "\ufeff---\r\n"
            "mixed-port: 7890\r\n"
            "port: 7890\r\n"
            "socks-port: 7891\r\n"
            "redir-port: 7892\r\n"
            "tproxy-port: 7893\r\n"
            "allow-lan: true\r\n"
            "bind-address: '*'\r\n"
            "external-controller: 0.0.0.0:9090\r\n"
            "secret: leaked-old-secret\r\n"
            "routing-mark: 6666\r\n"
            "mode: global\r\n"
            "ipv6: false\r\n"
            "log-level: debug\r\n"
            "find-process-mode: off\r\n"
            "unified-delay: false\r\n"
            "tcp-concurrent: true\r\n"
            "keep-alive-idle: 15\r\n"
            "keep-alive-interval: 15\r\n"
            "profile:\r\n"
            "  store-selected: false\r\n"
            "  store-fake-ip: true\r\n"
            "'tun':\r\n"
            "  enable: true\r\n"
            "  stack: system\r\n"
            "  auto-route: true\r\n"
            "\"dns\":\r\n"
            "  enable: true\r\n"
            "  enhanced-mode: fake-ip\r\n"
            "  nameserver:\r\n"
            "    - 8.8.8.8\r\n"
            "sniffer:\r\n"
            "  enable: false\r\n"
            "proxies:\r\n"
            "  - name: '🇭🇰 香港 01'\r\n"
            "    type: vless\r\n"
            "    server: hk.example.com\r\n"
            "    port: 443\r\n"
            "proxy-groups:\r\n"
            "  - name: '🚀 节点选择'\r\n"
            "    type: select\r\n"
            "    proxies:\r\n"
            "      - '🇭🇰 香港 01'\r\n"
            "proxy-providers:\r\n"
            "  airport:\r\n"
            "    type: http\r\n"
            "rule-providers:\r\n"
            "  reject:\r\n"
            "    type: http\r\n"
            "rules:\r\n"
            "  - GEOIP,CN,DIRECT\r\n"
            "  - MATCH,🚀 节点选择\r\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            raw_path = td_path / "raw.yaml"
            out_path = td_path / "config.yaml"
            raw_path.write_bytes(sample_raw)

            env = os.environ.copy()
            env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
            proc = subprocess.run(
                [
                    sh,
                    to_posix_path(MODULE_DIR / "bin" / "config_merge.sh"),
                    to_posix_path(raw_path),
                    to_posix_path(out_path),
                    "rule",
                    "deadbeef0123456789abcdef01234567",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            merged_bytes = out_path.read_bytes()
            self.assertNotIn(b"\r", merged_bytes)
            self.assertFalse(merged_bytes.startswith(b"\xef\xbb\xbf"))
            merged = merged_bytes.decode("utf-8")

            # Verify our stealth TPROXY header
            self.assertIn("mixed-port: 0\n", merged)
            self.assertIn("port: 0\n", merged)
            self.assertIn("socks-port: 0\n", merged)
            self.assertIn("tproxy-port: 1536\n", merged)
            self.assertIn("routing-mark: 33554432\n", merged)
            self.assertIn("external-controller: '127.0.0.1:19097'\n", merged)
            self.assertIn("secret: 'deadbeef0123456789abcdef01234567'\n", merged)
            self.assertIn("mode: rule\n", merged)
            self.assertIn("tun:\n  enable: false\n", merged)
            self.assertIn("listen: '[::]:1053'\n", merged)
            self.assertIn("enhanced-mode: redir-host\n", merged)
            self.assertIn("bind-address: '*'\n", merged)
            self.assertIn("find-process-mode: strict\n", merged)
            self.assertIn("log-level: warning\n", merged)
            self.assertIn("tcp-concurrent: false\n", merged)
            self.assertIn("keep-alive-idle: 600\n", merged)
            self.assertIn("keep-alive-interval: 60\n", merged)

            # Verify all old conflicting values are gone
            for forbidden in (
                "7890",
                "7891",
                "7892",
                "7893",
                "9090",
                "leaked-old-secret",
                "routing-mark: 6666",
                "stack: system",
                "enhanced-mode: fake-ip",
                "keep-alive-idle: 15",
                "keep-alive-interval: 15",
                "tcp-concurrent: true",
                "\n---\n",
            ):
                self.assertNotIn(forbidden, merged)

            # Verify user body preserved intact
            for required in (
                "proxies:\n",
                "🇭🇰 香港 01",
                "proxy-groups:\n",
                "🚀 节点选择",
                "proxy-providers:\n",
                "rule-providers:\n",
                "rules:\n",
                "GEOIP,CN,DIRECT",
                "MATCH,🚀 节点选择",
            ):
                self.assertIn(required, merged)

    def test_config_merge_power_optimizations_and_scoped_rewrites(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        sample_raw = (
            "proxies:\n"
            "  - name: 'node-lazy-keep'\n"
            "    lazy: false\n"
            "    interval: 60\n"
            "proxy-groups:\n"
            "  - name: 'Auto Block'\n"
            "    type: url-test\n"
            "    lazy: false # keep block comment\n"
            "    interval: 90 # clamp to 600\n"
            "  - name: 'Auto Slow'\n"
            "    type: url-test\n"
            "    lazy: FALSE\n"
            "    interval: 1200\n"
            "  - name: 'Auto Zero'\n"
            "    type: url-test\n"
            "    interval: 0\n"
            "- { name: \"lazy: false\", type: url-test, interval: 90, lazy: False, proxies: ['node-lazy-keep'] } # inline comment\n"
            "  - {name: Compact, type: fallback, interval:300, lazy:false}\n"
            "proxy-providers:\n"
            "  sub1:\n"
            "    type: http\n"
            "    interval: 180\n"
            "    health-check:\n"
            "      enable: true\n"
            "      interval: 120\n"
            "      lazy: False\n"
            "  sub2:\n"
            "    type: http\n"
            "    interval: 3600\n"
            "    health-check: { enable: true, url: http://example.com, interval: 90, lazy: FALSE }\n"
            "rule-providers:\n"
            "  direct_rules:\n"
            "    type: http\n"
            "    interval: 300\n"
            "    lazy: false\n"
            "rules:\n"
            "  - MATCH,DIRECT\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            raw_path = td_path / "raw.yaml"
            out_path = td_path / "config.yaml"
            raw_path.write_bytes(sample_raw)

            env = os.environ.copy()
            env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
            proc = subprocess.run(
                [
                    sh,
                    to_posix_path(MODULE_DIR / "bin" / "config_merge.sh"),
                    to_posix_path(raw_path),
                    to_posix_path(out_path),
                    "rule",
                    "0123456789abcdef0123456789abcdef",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            merged = out_path.read_text(encoding="utf-8")

            # Header power settings & trimmed DoH lists
            self.assertIn("tcp-concurrent: false\n", merged)
            self.assertIn("keep-alive-idle: 600\n", merged)
            self.assertIn("keep-alive-interval: 60\n", merged)
            self.assertIn("find-process-mode: strict\n", merged)
            self.assertIn("log-level: warning\n", merged)
            self.assertIn(
                "  nameserver:\n"
                "    - 1.1.1.1\n"
                "    - 223.5.5.5\n"
                "    - https://cloudflare-dns.com/dns-query\n"
                "    - https://dns.alidns.com/dns-query\n",
                merged,
            )
            self.assertIn(
                "  fallback:\n"
                "    - https://dns.google/dns-query\n"
                "  fallback-filter:\n",
                merged,
            )

            # proxy-groups rewrites (block, flow, col-0 list item, comments & quoted literals preserved)
            self.assertIn("    lazy: true # keep block comment\n", merged)
            self.assertIn("    interval: 600 # clamp to 600\n", merged)
            self.assertIn("    lazy: true\n    interval: 1200\n", merged)
            self.assertIn("    interval: 0\n", merged)
            self.assertIn(
                "- { name: \"lazy: false\", type: url-test, interval: 600, lazy: true, proxies: ['node-lazy-keep'] } # inline comment\n",
                merged,
            )
            self.assertIn("  - {name: Compact, type: fallback, interval:600, lazy:true}\n", merged)

            # proxy-providers rewrites (block & inline health-check, while 3600 untouched)
            self.assertIn("  sub1:\n    type: http\n    interval: 600\n", merged)
            self.assertIn("      interval: 600\n      lazy: true\n", merged)
            self.assertIn("  sub2:\n    type: http\n    interval: 3600\n", merged)
            self.assertIn(
                "    health-check: { enable: true, url: http://example.com, interval: 600, lazy: true }\n",
                merged,
            )

            # Outside proxy-groups / proxy-providers must remain completely untouched
            self.assertIn("  - name: 'node-lazy-keep'\n    lazy: false\n    interval: 60\n", merged)
            self.assertIn("rule-providers:\n  direct_rules:\n    type: http\n    interval: 300\n    lazy: false\n", merged)

    def test_tproxy_rules_apply_v4_v6_bypass_security_and_dns_symmetry(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        def run_apply_with_v6_nat(v6_nat_supported: bool) -> tuple[int, list[str], list[str]]:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                stubs = td_path / "stubs"
                stubs.mkdir()
                v4_log = td_path / "v4.log"
                v6_log = td_path / "v6.log"

                ipt_stub = stubs / "iptables"
                ipt_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(v4_log)}"\n'
                    'case " $* " in *" -D "*) exit 1 ;; esac\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip6t_stub = stubs / "ip6tables"
                nat_fail_clause = 'case " $* " in *" -t nat "*) exit 1 ;; esac\n' if not v6_nat_supported else ""
                ip6t_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(v6_log)}"\n'
                    'case " $* " in *" -D "*) exit 1 ;; esac\n'
                    f"{nat_fail_clause}"
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip_stub = stubs / "ip"
                ip_stub.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = "rule" ] && [ "$2" = "del" ]; then exit 1; fi\n'
                    'if [ "$1" = "-6" ] && [ "$2" = "rule" ] && [ "$3" = "del" ]; then exit 1; fi\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )

                env = os.environ.copy()
                env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(td_path / "data")
                env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
                env["MIHOMO_TPROXY_IPTABLES"] = to_posix_path(ipt_stub)
                env["MIHOMO_TPROXY_IP6TABLES"] = to_posix_path(ip6t_stub)
                env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
                env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))

                proc = subprocess.run(
                    [sh, to_posix_path(MODULE_DIR / "bin" / "tproxy_rules.sh"), "apply"],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                v4_lines = v4_log.read_text(encoding="utf-8").splitlines() if v4_log.exists() else []
                v6_lines = v6_log.read_text(encoding="utf-8").splitlines() if v6_log.exists() else []
                return proc.returncode, v4_lines, v6_lines

        # Case 1: Kernel supports ip6table_nat
        rc1, v4_1, v6_1 = run_apply_with_v6_nat(v6_nat_supported=True)
        self.assertEqual(rc1, 0)
        for ruleset in (v4_1, v6_1):
            joined = "\n".join(ruleset)
            # No multiport dependency; 4 explicit single-port external DROP rules
            self.assertNotIn("multiport", joined)
            for drop_rule in (
                "-t mangle -A MIHOMO_EXTERNAL ! -i lo -p tcp --dport 1536 -j DROP",
                "-t mangle -A MIHOMO_EXTERNAL ! -i lo -p udp --dport 1536 -j DROP",
                "-t mangle -A MIHOMO_EXTERNAL ! -i lo -p tcp --dport 1053 -j DROP",
                "-t mangle -A MIHOMO_EXTERNAL ! -i lo -p udp --dport 1053 -j DROP",
            ):
                self.assertIn(drop_rule, joined)
            # Explicit netd / protectedFromVpn / AID_RADIO bypasses in both MIHOMO_LOCAL and MIHOMO_DNS
            for chain_flag in ("-t mangle -A MIHOMO_LOCAL", "-t nat -A MIHOMO_DNS"):
                self.assertIn(f"{chain_flag} -m mark --mark 0x10000/0x10000 -j RETURN", joined)
                self.assertIn(f"{chain_flag} -m mark --mark 0x20000/0x20000 -j RETURN", joined)
                self.assertIn(f"{chain_flag} -m owner --uid-owner 1001 -j RETURN", joined)

        v6_1_joined = "\n".join(v6_1)
        self.assertIn("-t nat -A OUTPUT -j MIHOMO_DNS", v6_1_joined)
        self.assertIn("-t mangle -A MIHOMO_LOCAL -p udp --dport 53 -j RETURN", v6_1_joined)
        self.assertIn("-t mangle -A MIHOMO_LOCAL -p tcp --dport 53 -j RETURN", v6_1_joined)

        # Case 2: Kernel lacks ip6table_nat -> IPv6 port 53 must NOT RETURN (falls through to TPROXY MARK)
        rc2, _, v6_2 = run_apply_with_v6_nat(v6_nat_supported=False)
        self.assertEqual(rc2, 0)
        v6_2_joined = "\n".join(v6_2)
        self.assertNotIn("-t nat -A OUTPUT -j MIHOMO_DNS", v6_2_joined)
        self.assertNotIn("-t mangle -A MIHOMO_LOCAL -p udp --dport 53 -j RETURN", v6_2_joined)
        self.assertNotIn("-t mangle -A MIHOMO_LOCAL -p tcp --dport 53 -j RETURN", v6_2_joined)
        self.assertIn("-t mangle -A MIHOMO_LOCAL -p udp -j MARK --set-xmark 0x01000000/0x01000000", v6_2_joined)
        self.assertIn("-t mangle -A MIHOMO_LOCAL -p tcp -j MARK --set-xmark 0x01000000/0x01000000", v6_2_joined)

    def test_tproxy_guard_crash_clears_rules_immediately_and_enforces_restart_limit(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            mod_bin = td_path / "mod" / "bin"
            mod_bin.mkdir(parents=True)
            data_dir = td_path / "data"
            state_dir = data_dir / "state"
            logs_dir = data_dir / "logs"
            runtime_dir = data_dir / "runtime"
            state_dir.mkdir(parents=True)
            logs_dir.mkdir(parents=True)
            runtime_dir.mkdir(parents=True)

            shutil.copy2(MODULE_DIR / "bin" / "common.sh", mod_bin / "common.sh")
            shutil.copy2(MODULE_DIR / "bin" / "tproxy_guard.sh", mod_bin / "tproxy_guard.sh")

            rules_trace = td_path / "rules.trace"
            mihomo_runs = td_path / "mihomo.runs"

            # Stub tproxy_rules.sh that records every clear/apply call
            rules_stub = mod_bin / "tproxy_rules.sh"
            rules_stub.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$1" >> "{to_posix_path(rules_trace)}"\n'
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )

            stubs = td_path / "stubs"
            stubs.mkdir()

            busybox_stub = stubs / "busybox"
            busybox_stub.write_text(
                "#!/bin/sh\n"
                'cmd="$1"; shift\n'
                'case "$cmd" in\n'
                '  setuidgid) shift; exec "$@" ;;\n'
                '  usleep) exit 0 ;;\n'
                '  awk) exec awk "$@" ;;\n'
                '  base64) exec base64 "$@" ;;\n'
                '  hexdump) exit 1 ;;\n'
                '  *) exec "$cmd" "$@" ;;\n'
                "esac\n",
                encoding="utf-8",
                newline="\n",
            )
            ip_stub = stubs / "ip"
            ip_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")
            curl_stub = stubs / "curl"
            curl_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")

            # Stub mihomo that crashes immediately with code 137 after recording its invocation
            mihomo_stub = stubs / "mihomo"
            mihomo_stub.write_text(
                "#!/bin/sh\n"
                f'printf "run\\n" >> "{to_posix_path(mihomo_runs)}"\n'
                "exit 137\n",
                encoding="utf-8",
                newline="\n",
            )

            (state_dir / "autostart").write_text("1\n", encoding="utf-8", newline="\n")
            (state_dir / "api_secret").write_text("0123456789abcdef0123456789abcdef\n", encoding="utf-8", newline="\n")
            # Pre-seed >1 MB log to verify 1 MB log rotation on launch
            (logs_dir / "mihomo.log").write_bytes(b"X" * 1050000)

            env = os.environ.copy()
            env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
            env["MIHOMO_TPROXY_BUSYBOX"] = to_posix_path(busybox_stub)
            env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
            env["MIHOMO_TPROXY_CURL"] = to_posix_path(curl_stub)
            env["MIHOMO_TPROXY_BIN"] = to_posix_path(mihomo_stub)
            env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))
            env["MIHOMO_TPROXY_NO_BROADCAST"] = "1"
            env["MIHOMO_TPROXY_GUARD_DELAY"] = "0"

            proc = subprocess.run(
                [sh, to_posix_path(mod_bin / "tproxy_guard.sh")],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )

            # Should exit 1 once crash limit (3 automatic restarts in 120s) is exhausted
            self.assertEqual(proc.returncode, 1, proc.stderr)
            # 1 initial launch + 3 bounded automatic restarts = 4 total executions
            runs = mihomo_runs.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(runs), 4)
            # Rules must be cleared immediately on crash and remain cleared at exit
            actions = rules_trace.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(actions.count("clear"), 4)
            self.assertEqual(actions[0], "clear")
            self.assertEqual(actions[-1], "clear")
            # Log rotation > 1 MB occurred and crash limit message was logged
            self.assertTrue((logs_dir / "mihomo.log.1").is_file())
            self.assertGreater((logs_dir / "mihomo.log.1").stat().st_size, 1048576)
            log_text = (logs_dir / "mihomo.log").read_text(encoding="utf-8")
            self.assertIn("code=137", log_text)
            self.assertIn("crash limit reached, staying in direct mode", log_text)
            # PID files cleaned up cleanly
            self.assertFalse((state_dir / "mihomo.pid").exists())
            self.assertFalse((state_dir / "guard.pid").exists())

    def test_tproxy_guard_recovers_after_single_crash_and_stops_cleanly(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            mod_bin = td_path / "mod" / "bin"
            mod_bin.mkdir(parents=True)
            data_dir = td_path / "data"
            state_dir = data_dir / "state"
            logs_dir = data_dir / "logs"
            runtime_dir = data_dir / "runtime"
            state_dir.mkdir(parents=True)
            logs_dir.mkdir(parents=True)
            runtime_dir.mkdir(parents=True)

            shutil.copy2(MODULE_DIR / "bin" / "common.sh", mod_bin / "common.sh")
            shutil.copy2(MODULE_DIR / "bin" / "tproxy_guard.sh", mod_bin / "tproxy_guard.sh")
            shutil.copy2(MODULE_DIR / "bin" / "tproxy_ctl.sh", mod_bin / "tproxy_ctl.sh")

            rules_trace = td_path / "rules.trace"
            crash_once_marker = td_path / "crashed_once"

            rules_stub = mod_bin / "tproxy_rules.sh"
            rules_stub.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$1" >> "{to_posix_path(rules_trace)}"\n'
                'if [ "$1" = "status" ]; then exit 0; fi\n'
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )

            stubs = td_path / "stubs"
            stubs.mkdir()
            busybox_stub = stubs / "busybox"
            busybox_stub.write_text(
                "#!/bin/sh\n"
                'cmd="$1"; shift\n'
                'case "$cmd" in\n'
                '  setuidgid) shift; exec "$@" ;;\n'
                '  usleep) sleep 0.05 2>/dev/null || : ; exit 0 ;;\n'
                '  awk) exec awk "$@" ;;\n'
                '  base64) exec base64 "$@" ;;\n'
                '  hexdump) exit 1 ;;\n'
                '  *) exec "$cmd" "$@" ;;\n'
                "esac\n",
                encoding="utf-8",
                newline="\n",
            )
            ip_stub = stubs / "ip"
            ip_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")
            curl_stub = stubs / "curl"
            curl_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")

            # First run crashes immediately (code 137); second run stays alive until stopped
            mihomo_stub = stubs / "mihomo"
            mihomo_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-v" ]; then echo "Mihomo Meta v1.19.36 linux arm64"; exit 0; fi\n'
                f'if [ ! -f "{to_posix_path(crash_once_marker)}" ]; then\n'
                f'  : > "{to_posix_path(crash_once_marker)}"\n'
                "  exit 137\n"
                "fi\n"
                "sleep 30\n",
                encoding="utf-8",
                newline="\n",
            )

            (state_dir / "autostart").write_text("1\n", encoding="utf-8", newline="\n")
            (state_dir / "api_secret").write_text("0123456789abcdef0123456789abcdef\n", encoding="utf-8", newline="\n")

            env = os.environ.copy()
            env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
            env["MIHOMO_TPROXY_BUSYBOX"] = to_posix_path(busybox_stub)
            env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
            env["MIHOMO_TPROXY_CURL"] = to_posix_path(curl_stub)
            env["MIHOMO_TPROXY_BIN"] = to_posix_path(mihomo_stub)
            env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))
            env["MIHOMO_TPROXY_NO_BROADCAST"] = "1"
            env["MIHOMO_TPROXY_GUARD_DELAY"] = "0"

            guard_proc = subprocess.Popen(
                [sh, to_posix_path(mod_bin / "tproxy_guard.sh")],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
            )
            try:
                # Wait up to 10s for crash -> clear -> auto-recovery -> apply
                import time

                deadline = time.time() + 10.0
                recovered = False
                while time.time() < deadline:
                    if rules_trace.exists():
                        actions = rules_trace.read_text(encoding="utf-8").splitlines()
                        if "clear" in actions and "apply" in actions and (state_dir / "mihomo.pid").is_file():
                            recovered = True
                            break
                    time.sleep(0.1)
                self.assertTrue(recovered, "Guard did not recover mihomo and re-apply rules after crash")
                actions = rules_trace.read_text(encoding="utf-8").splitlines()
                self.assertEqual(actions[:2], ["clear", "apply"])

                # Now stop cleanly via tproxy_ctl.sh stop
                stop_res = subprocess.run(
                    [sh, to_posix_path(mod_bin / "tproxy_ctl.sh"), "stop"],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(stop_res.returncode, 0, stop_res.stderr)
                st = json.loads(stop_res.stdout.strip())
                self.assertTrue(st["ok"])
                self.assertFalse(st["running"])
                guard_proc.wait(timeout=10)
                self.assertFalse((state_dir / "guard.pid").exists())
                self.assertFalse((state_dir / "mihomo.pid").exists())
                self.assertFalse((state_dir / "stopping").exists())
            finally:
                if guard_proc.poll() is None:
                    guard_proc.kill()
                    guard_proc.wait(timeout=5)

    def test_tproxy_ctl_start_via_guard_stop_and_rules_failure_rollback(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            mod_bin = td_path / "mod" / "bin"
            mod_bin.mkdir(parents=True)
            data_dir = td_path / "data"
            prof_dir = data_dir / "profiles" / "sub_1"
            state_dir = data_dir / "state"
            prof_dir.mkdir(parents=True)
            state_dir.mkdir(parents=True)

            for name in ("common.sh", "config_merge.sh", "tproxy_guard.sh", "tproxy_ctl.sh"):
                shutil.copy2(MODULE_DIR / "bin" / name, mod_bin / name)

            rules_fail_flag = td_path / "fail_apply"
            rules_active_flag = td_path / "rules_active"
            rules_stub = mod_bin / "tproxy_rules.sh"
            rules_stub.write_text(
                "#!/bin/sh\n"
                'case "$1" in\n'
                f'  apply) if [ -f "{to_posix_path(rules_fail_flag)}" ]; then exit 1; fi; : > "{to_posix_path(rules_active_flag)}"; exit 0 ;;\n'
                f'  clear) rm -f "{to_posix_path(rules_active_flag)}"; exit 0 ;;\n'
                f'  status) [ -f "{to_posix_path(rules_active_flag)}" ]; exit $? ;;\n'
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )

            stubs = td_path / "stubs"
            stubs.mkdir()
            busybox_stub = stubs / "busybox"
            busybox_stub.write_text(
                "#!/bin/sh\n"
                'cmd="$1"; shift\n'
                'case "$cmd" in\n'
                '  setuidgid) shift; exec "$@" ;;\n'
                '  usleep) sleep 0.05 2>/dev/null || : ; exit 0 ;;\n'
                '  awk) exec awk "$@" ;;\n'
                '  base64) exec base64 "$@" ;;\n'
                '  hexdump) exit 1 ;;\n'
                '  *) exec "$cmd" "$@" ;;\n'
                "esac\n",
                encoding="utf-8",
                newline="\n",
            )
            ip_stub = stubs / "ip"
            ip_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")
            curl_stub = stubs / "curl"
            curl_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
            mihomo_stub = stubs / "mihomo"
            mihomo_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-v" ]; then echo "Mihomo Meta v1.19.36 linux arm64"; exit 0; fi\n'
                'if [ "$1" = "-t" ]; then exit 0; fi\n'
                "sleep 30\n",
                encoding="utf-8",
                newline="\n",
            )

            (prof_dir / "raw.yaml").write_text("proxies: []\nrules:\n  - MATCH,DIRECT\n", encoding="utf-8", newline="\n")
            (state_dir / "active_profile").write_text("sub_1\n", encoding="utf-8", newline="\n")

            env = os.environ.copy()
            env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
            env["MIHOMO_TPROXY_BUSYBOX"] = to_posix_path(busybox_stub)
            env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
            env["MIHOMO_TPROXY_CURL"] = to_posix_path(curl_stub)
            env["MIHOMO_TPROXY_BIN"] = to_posix_path(mihomo_stub)
            env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))
            env["MIHOMO_TPROXY_NO_BROADCAST"] = "1"

            ctl = to_posix_path(mod_bin / "tproxy_ctl.sh")

            try:
                # 1. Start succeeds via tproxy_guard.sh
                res_start = subprocess.run([sh, ctl, "start"], capture_output=True, text=True, env=env, timeout=20, check=False)
                self.assertEqual(res_start.returncode, 0, res_start.stderr + res_start.stdout)
                st_on = json.loads(res_start.stdout.strip())
                self.assertTrue(st_on["ok"])
                self.assertTrue(st_on["running"])
                self.assertTrue(st_on["rulesActive"])
                self.assertTrue((state_dir / "guard.pid").is_file())
                self.assertTrue((state_dir / "mihomo.pid").is_file())
                self.assertEqual((state_dir / "autostart").read_text(encoding="utf-8").strip(), "1")

                # 2. Stop cleans up guard, mihomo, pids, stopping flag, autostart=0
                res_stop = subprocess.run([sh, ctl, "stop"], capture_output=True, text=True, env=env, timeout=20, check=False)
                self.assertEqual(res_stop.returncode, 0, res_stop.stderr)
                st_off = json.loads(res_stop.stdout.strip())
                self.assertTrue(st_off["ok"])
                self.assertFalse(st_off["running"])
                self.assertFalse(st_off["rulesActive"])
                self.assertFalse((state_dir / "guard.pid").exists())
                self.assertFalse((state_dir / "mihomo.pid").exists())
                self.assertFalse((state_dir / "stopping").exists())
                self.assertEqual((state_dir / "autostart").read_text(encoding="utf-8").strip(), "0")

                # 3. RULES_FAILED rolls back autostart=0, kills guard+mihomo, removes pid/stopping files
                rules_fail_flag.write_text("1", encoding="utf-8")
                res_fail = subprocess.run([sh, ctl, "start"], capture_output=True, text=True, env=env, timeout=20, check=False)
                self.assertEqual(res_fail.returncode, 6, res_fail.stdout + res_fail.stderr)
                err = json.loads(res_fail.stdout.strip())
                self.assertFalse(err["ok"])
                self.assertEqual(err["error"], "RULES_FAILED")
                self.assertEqual((state_dir / "autostart").read_text(encoding="utf-8").strip(), "0")
                self.assertFalse((state_dir / "guard.pid").exists())
                self.assertFalse((state_dir / "mihomo.pid").exists())
                self.assertFalse((state_dir / "stopping").exists())
                self.assertFalse(rules_active_flag.exists())
            finally:
                subprocess.run([sh, ctl, "stop"], capture_output=True, text=True, env=env, timeout=15, check=False)

    def test_tproxy_ctl_profile_secret_bypass_mode_and_guards(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            stubs = td_path / "stubs"
            stubs.mkdir()

            # Stub ip (returns 1 for tun0 by default, or 0 if TUN_FLAG file exists)
            tun_flag = td_path / "tun_on"
            ip_stub = stubs / "ip"
            ip_stub.write_text(
                "#!/bin/sh\n"
                f'if [ "$1" = "link" ] && [ "$2" = "show" ] && [ "$3" = "tun0" ]; then [ -f "{to_posix_path(tun_flag)}" ]; exit $?; fi\n'
                "exit 1\n",
                encoding="utf-8",
                newline="\n",
            )
            ipt_stub = stubs / "iptables"
            ipt_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")
            mihomo_stub = stubs / "mihomo"
            mihomo_stub.write_text("#!/bin/sh\necho 'Mihomo Meta v1.19.36 linux arm64'\nexit 0\n", encoding="utf-8", newline="\n")

            env = os.environ.copy()
            env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
            env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
            env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
            env["MIHOMO_TPROXY_IPTABLES"] = to_posix_path(ipt_stub)
            env["MIHOMO_TPROXY_BIN"] = to_posix_path(mihomo_stub)
            env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))
            env["MIHOMO_TPROXY_NO_BROADCAST"] = "1"

            ctl = to_posix_path(MODULE_DIR / "bin" / "tproxy_ctl.sh")

            def run_ctl(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run([sh, ctl, *args], capture_output=True, text=True, env=env, check=False)

            # 1. Status when clean
            res = run_ctl("status")
            self.assertEqual(res.returncode, 0, res.stderr)
            st = json.loads(res.stdout.strip())
            self.assertTrue(st["ok"])
            self.assertFalse(st["running"])
            self.assertEqual(st["apiPort"], 19097)
            self.assertEqual(st["mode"], "rule")
            self.assertEqual(st["coreVersion"], "v1.19.36")

            # 2. Secret generation is 32-hex and stable
            sec1 = run_ctl("get-secret").stdout.strip()
            sec2 = run_ctl("get-secret").stdout.strip()
            self.assertEqual(len(sec1), 32)
            self.assertEqual(sec1, sec2)

            # 3. Start fails cleanly with NO_PROFILE
            res_noprof = run_ctl("start")
            self.assertEqual(res_noprof.returncode, 3)
            self.assertEqual(json.loads(res_noprof.stdout.strip())["error"], "NO_PROFILE")

            # 4. Start fails cleanly with TUN_ACTIVE when tun0 exists
            tun_flag.write_text("1", encoding="utf-8")
            res_tun = run_ctl("start")
            self.assertEqual(res_tun.returncode, 2)
            self.assertEqual(json.loads(res_tun.stdout.strip())["error"], "TUN_ACTIVE")
            tun_flag.unlink()

            # 5. Save profile with Chinese name & tricky URL, list never leaks URL
            name_b64 = base64.b64encode("主力 ✈️ 订阅".encode("utf-8")).decode("ascii")
            secret_url = "https://sub.example.com/api?token=abc$123&flag=clash"
            url_b64 = base64.b64encode(secret_url.encode("utf-8")).decode("ascii")
            res_save = run_ctl("save-profile", "sub_main", name_b64, url_b64)
            self.assertEqual(res_save.returncode, 0, res_save.stderr)
            self.assertTrue(json.loads(res_save.stdout.strip())["ok"])

            res_list = run_ctl("list-profiles")
            self.assertNotIn(secret_url, res_list.stdout)
            listed = json.loads(res_list.stdout.strip())
            self.assertEqual(len(listed["profiles"]), 1)
            self.assertEqual(listed["profiles"][0]["name"], "主力 ✈️ 订阅")
            self.assertTrue(listed["profiles"][0]["hasUrl"])

            # 6. Set & get bypass packages (dedup & filter invalid)
            bypass_b64 = base64.b64encode(
                b"com.tencent.mm\ncom.eg.android.AlipayGphone\ncom.tencent.mm\ninvalid;cmd\n"
            ).decode("ascii")
            res_bp = run_ctl("set-bypass", bypass_b64)
            self.assertEqual(res_bp.returncode, 0, res_bp.stderr)
            self.assertEqual(json.loads(res_bp.stdout.strip())["bypassCount"], 2)
            pkgs = json.loads(run_ctl("get-bypass").stdout.strip())["packages"]
            self.assertEqual(pkgs, ["com.tencent.mm", "com.eg.android.AlipayGphone"])

            # 7. Set mode
            self.assertTrue(json.loads(run_ctl("set-mode", "global").stdout.strip())["ok"])
            self.assertEqual(json.loads(run_ctl("status").stdout.strip())["mode"], "global")
            self.assertFalse(json.loads(run_ctl("set-mode", "bogus").stdout.strip())["ok"])

            # 8. Delete profile
            self.assertTrue(json.loads(run_ctl("delete-profile", "sub_main").stdout.strip())["ok"])
            self.assertEqual(json.loads(run_ctl("list-profiles").stdout.strip())["profiles"], [])

    def test_tproxy_rules_status_requires_output_prerouting_and_ip_rule(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            stubs = td_path / "stubs"
            stubs.mkdir()
            state = td_path / "state"
            state.mkdir()

            out_flag = state / "output_ok"
            pre_flag = state / "prerouting_ok"
            rule_flag = state / "ip_rule_ok"

            ipt_stub = stubs / "iptables"
            ipt_stub.write_text(
                "#!/bin/sh\n"
                'case " $* " in\n'
                f'  *" -C OUTPUT -j MIHOMO_LOCAL "*) [ -f "{to_posix_path(out_flag)}" ]; exit $? ;;\n'
                f'  *" -C PREROUTING -j MIHOMO_EXTERNAL "*) [ -f "{to_posix_path(pre_flag)}" ]; exit $? ;;\n'
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            ip_stub = stubs / "ip"
            ip_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "rule" ] && [ "$2" = "show" ]; then\n'
                f'  if [ -f "{to_posix_path(rule_flag)}" ]; then echo "10000:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024"; fi\n'
                "  exit 0\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )

            env = os.environ.copy()
            env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(td_path / "data")
            env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
            env["MIHOMO_TPROXY_IPTABLES"] = to_posix_path(ipt_stub)
            env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
            env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))

            rules_script = to_posix_path(MODULE_DIR / "bin" / "tproxy_rules.sh")

            def check_rc() -> int:
                return subprocess.run(
                    [sh, rules_script, "status"], capture_output=True, text=True, env=env, check=False
                ).returncode

            # All three present -> 0
            out_flag.write_text("1", encoding="utf-8")
            pre_flag.write_text("1", encoding="utf-8")
            rule_flag.write_text("1", encoding="utf-8")
            self.assertEqual(check_rc(), 0)

            # Missing PREROUTING jump -> non-zero
            pre_flag.unlink()
            self.assertNotEqual(check_rc(), 0)
            pre_flag.write_text("1", encoding="utf-8")

            # Missing OUTPUT jump -> non-zero
            out_flag.unlink()
            self.assertNotEqual(check_rc(), 0)
            out_flag.write_text("1", encoding="utf-8")

            # Missing ip rule lookup 2024 -> non-zero
            rule_flag.unlink()
            self.assertNotEqual(check_rc(), 0)

    def test_tproxy_ctl_toggle_repairs_missing_rules_when_mihomo_running(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            stubs = td_path / "stubs"
            stubs.mkdir()
            rules_applied_flag = td_path / "rules_applied"

            # Stub iptables: -C succeeds only after apply sets rules_applied_flag
            ipt_stub = stubs / "iptables"
            ipt_stub.write_text(
                "#!/bin/sh\n"
                'case " $* " in\n'
                f'  *" -C OUTPUT -j MIHOMO_LOCAL "*|*" -C PREROUTING -j MIHOMO_EXTERNAL "*) [ -f "{to_posix_path(rules_applied_flag)}" ]; exit $? ;;\n'
                f'  *" -I PREROUTING 1 -j MIHOMO_EXTERNAL "*) : > "{to_posix_path(rules_applied_flag)}"; exit 0 ;;\n'
                f'  *" -D PREROUTING -j MIHOMO_EXTERNAL "*) rm -f "{to_posix_path(rules_applied_flag)}"; exit 1 ;;\n'
                '  *" -D "*) exit 1 ;;\n'
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            ip_stub = stubs / "ip"
            ip_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "link" ] && [ "$2" = "show" ] && [ "$3" = "tun0" ]; then exit 1; fi\n'
                'if [ "$1" = "rule" ] && [ "$2" = "show" ]; then\n'
                f'  if [ -f "{to_posix_path(rules_applied_flag)}" ]; then echo "10000:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024"; fi\n'
                "  exit 0\n"
                "fi\n"
                'if [ "$1" = "rule" ] && [ "$2" = "del" ]; then exit 1; fi\n'
                'if [ "$1" = "-6" ] && [ "$2" = "rule" ] && [ "$3" = "del" ]; then exit 1; fi\n'
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            mihomo_stub = stubs / "mihomo"
            mihomo_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-v" ]; then echo "Mihomo Meta v1.19.36 linux arm64"; exit 0; fi\n'
                "sleep 30\n",
                encoding="utf-8",
                newline="\n",
            )

            # Seed an active profile and a running mihomo process whose rules are missing
            prof_dir = data_dir / "profiles" / "sub_1"
            prof_dir.mkdir(parents=True)
            (prof_dir / "raw.yaml").write_text("proxies: []\n", encoding="utf-8", newline="\n")
            state_dir = data_dir / "state"
            state_dir.mkdir(parents=True)
            (state_dir / "active_profile").write_text("sub_1\n", encoding="utf-8", newline="\n")

            env = os.environ.copy()
            env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
            env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
            env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
            env["MIHOMO_TPROXY_IPTABLES"] = to_posix_path(ipt_stub)
            env["MIHOMO_TPROXY_IP6TABLES"] = "/nonexistent/ip6tables"
            env["MIHOMO_TPROXY_BIN"] = to_posix_path(mihomo_stub)
            env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))
            env["MIHOMO_TPROXY_NO_BROADCAST"] = "1"

            ctl = to_posix_path(MODULE_DIR / "bin" / "tproxy_ctl.sh")

            # Spawn stub mihomo via POSIX sh so kill -0 and /proc/$pid/cmdline work in MSYS2
            msys_pid = ""
            try:
                pid_out = subprocess.run(
                    [
                        sh,
                        "-c",
                        f'"{to_posix_path(mihomo_stub)}" </dev/null >/dev/null 2>&1 & echo $!',
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                msys_pid = pid_out.stdout.strip()
                (state_dir / "mihomo.pid").write_text(f"{msys_pid}\n", encoding="utf-8", newline="\n")

                # Verify status reports running=True, rulesActive=False
                st_before = json.loads(
                    subprocess.run([sh, ctl, "status"], capture_output=True, text=True, env=env, check=True).stdout.strip()
                )
                self.assertTrue(st_before["running"])
                self.assertFalse(st_before["rulesActive"])

                # Toggle should call cmd_start and repair rules rather than stopping mihomo
                res_toggle = subprocess.run([sh, ctl, "toggle"], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(res_toggle.returncode, 0, res_toggle.stderr)
                st_after = json.loads(res_toggle.stdout.strip())
                self.assertTrue(st_after["ok"])
                self.assertTrue(st_after["running"])
                self.assertTrue(st_after["rulesActive"])
                self.assertEqual(st_after["pid"], st_before["pid"])

                # Second toggle (now both running & rulesActive) should stop cleanly
                res_stop = subprocess.run([sh, ctl, "toggle"], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(res_stop.returncode, 0, res_stop.stderr)
                st_stopped = json.loads(res_stop.stdout.strip())
                self.assertTrue(st_stopped["ok"])
                self.assertFalse(st_stopped["running"])
                self.assertFalse(st_stopped["rulesActive"])
            finally:
                if msys_pid:
                    subprocess.run([sh, "-c", f"kill -KILL {msys_pid} 2>/dev/null || :"], check=False)
                subprocess.run([sh, ctl, "stop"], capture_output=True, text=True, env=env, check=False)

    def test_mihomo_local_http_nc_fallback_and_curl_detection(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        expected_secret = "abcdef0123456789abcdef0123456789"
        recorded: list[dict[str, object]] = []

        class MockMihomoHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _handle_req(self) -> None:
                auth = self.headers.get("Authorization", "")
                clen_raw = self.headers.get("Content-Length")
                body = self.rfile.read(int(clen_raw)) if clen_raw else b""
                recorded.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "auth": auth,
                        "content_type": self.headers.get("Content-Type", ""),
                        "content_length": int(clen_raw) if clen_raw is not None else None,
                        "body": body.decode("utf-8", errors="replace"),
                    }
                )
                if auth != f"Bearer {expected_secret}":
                    self.send_response(401)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                if self.path == "/fail500":
                    self.send_response(500)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                if self.command == "GET" and self.path == "/version":
                    payload = b'{"meta":true,"version":"v1.19.36"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(204)
                self.send_header("Connection", "close")
                self.end_headers()

            do_GET = _handle_req
            do_PUT = _handle_req
            do_PATCH = _handle_req

        server = HTTPServer(("127.0.0.1", 0), MockMihomoHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                stubs = td_path / "stubs"
                stubs.mkdir()

                nc_py = stubs / "nc_bridge.py"
                nc_py.write_text(
                    "import socket, sys\n"
                    "args = sys.argv[1:]\n"
                    "timeout = 5.0\n"
                    "i = 0\n"
                    "while i < len(args):\n"
                    "    if args[i] == '-w' and i + 1 < len(args):\n"
                    "        timeout = float(args[i + 1]); i += 2\n"
                    "    else:\n"
                    "        break\n"
                    "host, port = args[i], int(args[i + 1])\n"
                    "data = sys.stdin.buffer.read()\n"
                    "with socket.create_connection((host, port), timeout=timeout) as s:\n"
                    "    s.settimeout(timeout)\n"
                    "    if data:\n"
                    "        s.sendall(data)\n"
                    "    s.shutdown(socket.SHUT_WR)\n"
                    "    while True:\n"
                    "        chunk = s.recv(4096)\n"
                    "        if not chunk:\n"
                    "            break\n"
                    "        sys.stdout.buffer.write(chunk)\n"
                    "    sys.stdout.buffer.flush()\n",
                    encoding="utf-8",
                    newline="\n",
                )

                py_posix = to_posix_path(Path(sys.executable))
                busybox_stub = stubs / "busybox"
                busybox_stub.write_text(
                    "#!/bin/sh\n"
                    'cmd="$1"; shift\n'
                    'case "$cmd" in\n'
                    f'  nc) exec "{py_posix}" "{to_posix_path(nc_py)}" "$@" ;;\n'
                    '  awk) exec awk "$@" ;;\n'
                    '  base64) exec base64 "$@" ;;\n'
                    '  *) exec "$cmd" "$@" ;;\n'
                    "esac\n",
                    encoding="utf-8",
                    newline="\n",
                )
                fake_curl = stubs / "fake_curl"
                fake_curl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")

                common_posix = to_posix_path(MODULE_DIR / "bin" / "common.sh")
                env = os.environ.copy()
                env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(td_path / "data")
                env["MIHOMO_TPROXY_BUSYBOX"] = to_posix_path(busybox_stub)
                env["MIHOMO_TPROXY_CURL"] = ""
                env["MIHOMO_TPROXY_API_PORT"] = str(port)

                # 1. has_curl detection: empty / nonexistent -> 1; executable -> 0
                rc_empty = subprocess.run(
                    [sh, "-c", f'. "{common_posix}"; has_curl'],
                    env=env,
                    check=False,
                ).returncode
                self.assertNotEqual(rc_empty, 0)

                env_nonexistent = env.copy()
                env_nonexistent["MIHOMO_TPROXY_CURL"] = "/nonexistent/curl"
                rc_missing = subprocess.run(
                    [sh, "-c", f'. "{common_posix}"; has_curl'],
                    env=env_nonexistent,
                    check=False,
                ).returncode
                self.assertNotEqual(rc_missing, 0)

                env_present = env.copy()
                env_present["MIHOMO_TPROXY_CURL"] = to_posix_path(fake_curl)
                rc_present = subprocess.run(
                    [sh, "-c", f'. "{common_posix}"; has_curl'],
                    env=env_present,
                    check=False,
                ).returncode
                self.assertEqual(rc_present, 0)

                # 2. GET /version succeeds with valid secret via nc fallback
                r_get = subprocess.run(
                    [sh, "-c", f'. "{common_posix}"; mihomo_local_http GET /version "{expected_secret}" "" 3'],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(r_get.returncode, 0, r_get.stderr)

                # 3. GET /version fails on 401
                r_unauth = subprocess.run(
                    [sh, "-c", f'. "{common_posix}"; mihomo_local_http GET /version "wrongsecret" "" 3'],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertNotEqual(r_unauth.returncode, 0)

                # 4. GET /fail500 fails on 500
                r_500 = subprocess.run(
                    [sh, "-c", f'. "{common_posix}"; mihomo_local_http GET /fail500 "{expected_secret}" "" 3'],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertNotEqual(r_500.returncode, 0)

                # 5. PUT /configs?force=true with UTF-8 JSON body checks exact byte Content-Length
                utf8_body = '{"path":"/data/adb/mihomo_tproxy/runtime/配置.yaml"}'
                r_put = subprocess.run(
                    [
                        sh,
                        "-c",
                        f'. "{common_posix}"; mihomo_local_http PUT "/configs?force=true" "{expected_secret}" \'{utf8_body}\' 5',
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(r_put.returncode, 0, r_put.stderr)

                # 6. PATCH /configs mode update
                r_patch = subprocess.run(
                    [
                        sh,
                        "-c",
                        f'. "{common_posix}"; mihomo_local_http PATCH "/configs" "{expected_secret}" \'{{"mode":"global"}}\' 5',
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(r_patch.returncode, 0, r_patch.stderr)

                put_reqs = [x for x in recorded if x["method"] == "PUT"]
                self.assertEqual(len(put_reqs), 1)
                self.assertEqual(put_reqs[0]["path"], "/configs?force=true")
                self.assertEqual(put_reqs[0]["content_type"], "application/json")
                self.assertEqual(put_reqs[0]["content_length"], len(utf8_body.encode("utf-8")))
                self.assertEqual(put_reqs[0]["body"], utf8_body)

                patch_reqs = [x for x in recorded if x["method"] == "PATCH"]
                self.assertEqual(len(patch_reqs), 1)
                self.assertEqual(patch_reqs[0]["body"], '{"mode":"global"}')
        finally:
            server.shutdown()
            server.server_close()

    def test_refresh_busybox_wget_indented_userinfo_and_get_profile_url(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            stubs = td_path / "stubs"
            stubs.mkdir()

            wget_args_log = td_path / "wget.args"
            busybox_stub = stubs / "busybox"
            busybox_stub.write_text(
                "#!/bin/sh\n"
                'cmd="$1"; shift\n'
                'case "$cmd" in\n'
                "  wget)\n"
                f'    printf "%s\\n" "$*" > "{to_posix_path(wget_args_log)}"\n'
                '    out=""\n'
                '    while [ "$#" -gt 0 ]; do\n'
                '      if [ "$1" = "-O" ]; then out="$2"; shift 2; continue; fi\n'
                "      shift\n"
                "    done\n"
                '    printf "proxies:\\n  - name: HK\\n    type: direct\\nrules:\\n  - MATCH,DIRECT\\n" > "$out"\n'
                '    printf "  HTTP/1.1 302 Found\\r\\n  Location: https://cdn.example/sub\\r\\n" >&2\n'
                '    printf "  HTTP/1.1 200 OK\\r\\n  Content-Type: text/plain\\r\\n" >&2\n'
                '    printf "  Subscription-Userinfo: upload=111; download=222; total=3333; expire=1900000000\\r\\n" >&2\n'
                "    exit 0\n"
                "    ;;\n"
                '  setuidgid) shift; exec "$@" ;;\n'
                '  awk) exec awk "$@" ;;\n'
                '  base64) exec base64 "$@" ;;\n'
                '  hexdump) exit 1 ;;\n'
                '  *) exec "$cmd" "$@" ;;\n'
                "esac\n",
                encoding="utf-8",
                newline="\n",
            )
            mihomo_stub = stubs / "mihomo"
            mihomo_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-t" ]; then exit 0; fi\n'
                'echo "Mihomo Meta v1.19.36 linux arm64"\n'
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            ip_stub = stubs / "ip"
            ip_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")

            env = os.environ.copy()
            env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
            env["MIHOMO_TPROXY_BUSYBOX"] = to_posix_path(busybox_stub)
            env["MIHOMO_TPROXY_CURL"] = ""
            env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
            env["MIHOMO_TPROXY_BIN"] = to_posix_path(mihomo_stub)
            env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))
            env["MIHOMO_TPROXY_NO_BROADCAST"] = "1"

            ctl = to_posix_path(MODULE_DIR / "bin" / "tproxy_ctl.sh")
            sub_url = "https://sub.example.com/clash?token=xyz&v=1"
            name_b64 = base64.b64encode("测试订阅".encode("utf-8")).decode("ascii")
            url_b64 = base64.b64encode(sub_url.encode("utf-8")).decode("ascii")

            save_res = subprocess.run([sh, ctl, "save-profile", "sub_wget", name_b64, url_b64], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(save_res.returncode, 0, save_res.stderr)

            # get-profile-url returns exact URL; list-profiles still never leaks it
            url_res = subprocess.run([sh, ctl, "get-profile-url", "sub_wget"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(url_res.returncode, 0, url_res.stderr)
            url_obj = json.loads(url_res.stdout.strip())
            self.assertTrue(url_obj["ok"])
            self.assertEqual(url_obj["profileId"], "sub_wget")
            self.assertEqual(url_obj["url"], sub_url)

            list_res = subprocess.run([sh, ctl, "list-profiles"], capture_output=True, text=True, env=env, check=False)
            self.assertNotIn(sub_url, list_res.stdout)

            # refresh uses busybox wget -S and parses 2-space-indented Subscription-Userinfo
            ref_res = subprocess.run([sh, ctl, "refresh", "sub_wget"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(ref_res.returncode, 0, ref_res.stdout + ref_res.stderr)
            ref_obj = json.loads(ref_res.stdout.strip())
            self.assertTrue(ref_obj["ok"])
            self.assertEqual(ref_obj["profileId"], "sub_wget")
            self.assertEqual(ref_obj["userinfo"], "upload=111; download=222; total=3333; expire=1900000000")
            self.assertGreater(ref_obj["updatedAt"], 0)
            wget_args = wget_args_log.read_text(encoding="utf-8")
            self.assertIn("-S", wget_args)
            self.assertIn("ClashMetaForAndroid/2.11.5", wget_args)
            self.assertTrue((data_dir / "profiles" / "sub_wget" / "raw.yaml").is_file())
            self.assertTrue((data_dir / "runtime" / "config.yaml").is_file())

            # Empty wget download (0 bytes) must fail with DOWNLOAD_FAILED
            busybox_stub.write_text(
                "#!/bin/sh\n"
                'cmd="$1"; shift\n'
                'case "$cmd" in\n'
                '  wget) out=""; while [ "$#" -gt 0 ]; do if [ "$1" = "-O" ]; then out="$2"; shift 2; continue; fi; shift; done; : > "$out"; exit 0 ;;\n'
                '  awk) exec awk "$@" ;;\n'
                '  base64) exec base64 "$@" ;;\n'
                '  *) exec "$cmd" "$@" ;;\n'
                "esac\n",
                encoding="utf-8",
                newline="\n",
            )
            ref_empty = subprocess.run([sh, ctl, "refresh", "sub_wget"], capture_output=True, text=True, env=env, check=False)
            self.assertNotEqual(ref_empty.returncode, 0)
            self.assertEqual(json.loads(ref_empty.stdout.strip())["error"], "DOWNLOAD_FAILED")

    def test_install_raw_validation_and_nc_reload_protocol(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        reloads: list[dict[str, str]] = []

        class ReloadHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _record(self) -> None:
                clen = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(clen).decode("utf-8", errors="replace")
                reloads.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "auth": self.headers.get("Authorization", ""),
                        "body": body,
                    }
                )
                self.send_response(204)
                self.send_header("Connection", "close")
                self.end_headers()

            do_PUT = _record
            do_PATCH = _record

        server = HTTPServer(("127.0.0.1", 0), ReloadHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        msys_pid = ""
        try:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                data_dir = td_path / "data"
                stubs = td_path / "stubs"
                stubs.mkdir()

                nc_py = stubs / "nc_bridge.py"
                nc_py.write_text(
                    "import socket, sys\n"
                    "args = sys.argv[1:]\n"
                    "timeout = 5.0\n"
                    "i = 0\n"
                    "while i < len(args):\n"
                    "    if args[i] == '-w' and i + 1 < len(args):\n"
                    "        timeout = float(args[i + 1]); i += 2\n"
                    "    else:\n"
                    "        break\n"
                    "host, port = args[i], int(args[i + 1])\n"
                    "data = sys.stdin.buffer.read()\n"
                    "with socket.create_connection((host, port), timeout=timeout) as s:\n"
                    "    s.settimeout(timeout)\n"
                    "    if data:\n"
                    "        s.sendall(data)\n"
                    "    s.shutdown(socket.SHUT_WR)\n"
                    "    while True:\n"
                    "        chunk = s.recv(4096)\n"
                    "        if not chunk:\n"
                    "            break\n"
                    "        sys.stdout.buffer.write(chunk)\n"
                    "    sys.stdout.buffer.flush()\n",
                    encoding="utf-8",
                    newline="\n",
                )
                py_posix = to_posix_path(Path(sys.executable))
                busybox_stub = stubs / "busybox"
                busybox_stub.write_text(
                    "#!/bin/sh\n"
                    'cmd="$1"; shift\n'
                    'case "$cmd" in\n'
                    f'  nc) exec "{py_posix}" "{to_posix_path(nc_py)}" "$@" ;;\n'
                    '  awk) exec awk "$@" ;;\n'
                    '  base64) exec base64 "$@" ;;\n'
                    '  hexdump) exit 1 ;;\n'
                    '  *) exec "$cmd" "$@" ;;\n'
                    "esac\n",
                    encoding="utf-8",
                    newline="\n",
                )
                fail_validate_flag = td_path / "fail_validate"
                mihomo_stub = stubs / "mihomo"
                mihomo_stub.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = "-t" ]; then\n'
                    f'  if [ -f "{to_posix_path(fail_validate_flag)}" ]; then echo "yaml syntax error" >&2; exit 1; fi\n'
                    "  exit 0\n"
                    "fi\n"
                    'if [ "$1" = "-v" ]; then echo "Mihomo Meta v1.19.36 linux arm64"; exit 0; fi\n'
                    "sleep 30\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip_stub = stubs / "ip"
                ip_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")

                env = os.environ.copy()
                env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
                env["MIHOMO_TPROXY_BUSYBOX"] = to_posix_path(busybox_stub)
                env["MIHOMO_TPROXY_CURL"] = ""
                env["MIHOMO_TPROXY_API_PORT"] = str(port)
                env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
                env["MIHOMO_TPROXY_BIN"] = to_posix_path(mihomo_stub)
                env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))
                env["MIHOMO_TPROXY_NO_BROADCAST"] = "1"

                ctl = to_posix_path(MODULE_DIR / "bin" / "tproxy_ctl.sh")

                # Prepare profile & running mihomo process
                name_b64 = base64.b64encode("AppFallback".encode("utf-8")).decode("ascii")
                url_b64 = base64.b64encode("https://strict-tls13.example/sub".encode("utf-8")).decode("ascii")
                subprocess.run([sh, ctl, "save-profile", "sub_app", name_b64, url_b64], capture_output=True, text=True, env=env, check=True)
                secret = subprocess.run([sh, ctl, "get-secret"], capture_output=True, text=True, env=env, check=True).stdout.strip()
                (data_dir / "state" / "active_profile").write_text("sub_app\n", encoding="utf-8", newline="\n")
                (data_dir / "profiles" / "sub_app" / "raw.yaml").write_text("proxies: []\nrules:\n  - MATCH,OLD\n", encoding="utf-8", newline="\n")

                pid_out = subprocess.run(
                    [sh, "-c", f'"{to_posix_path(mihomo_stub)}" </dev/null >/dev/null 2>&1 & echo $!'],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                msys_pid = pid_out.stdout.strip()
                (data_dir / "state" / "mihomo.pid").write_text(f"{msys_pid}\n", encoding="utf-8", newline="\n")

                # 1. Missing or empty file rejected
                empty_file = td_path / "empty.yaml"
                empty_file.write_bytes(b"")
                res_empty = subprocess.run([sh, ctl, "install-raw", "sub_app", to_posix_path(empty_file)], capture_output=True, text=True, env=env, check=False)
                self.assertNotEqual(res_empty.returncode, 0)
                self.assertEqual(json.loads(res_empty.stdout.strip())["error"], "INVALID_INPUT")

                res_missing = subprocess.run([sh, ctl, "install-raw", "sub_app", to_posix_path(td_path / "missing.yaml")], capture_output=True, text=True, env=env, check=False)
                self.assertNotEqual(res_missing.returncode, 0)
                self.assertEqual(json.loads(res_missing.stdout.strip())["error"], "INVALID_INPUT")

                # 2. Validation failure preserves old raw.yaml and does NOT reload
                new_yaml = td_path / "downloaded.yaml"
                new_yaml.write_text("proxies:\n  - name: JP-01\n    type: direct\nrules:\n  - MATCH,DIRECT\n", encoding="utf-8", newline="\n")
                fail_validate_flag.write_text("1", encoding="utf-8")
                res_bad = subprocess.run([sh, ctl, "install-raw", "sub_app", to_posix_path(new_yaml)], capture_output=True, text=True, env=env, check=False)
                self.assertNotEqual(res_bad.returncode, 0)
                self.assertEqual(json.loads(res_bad.stdout.strip())["error"], "INVALID_SUBSCRIPTION")
                self.assertIn("MATCH,OLD", (data_dir / "profiles" / "sub_app" / "raw.yaml").read_text(encoding="utf-8"))
                self.assertEqual(len(reloads), 0)
                fail_validate_flag.unlink()

                # 3. Valid install-raw with userinfo_b64 updates raw.yaml, meta.env, runtime/config.yaml and hot-reloads via nc
                ui_val = "upload=500; download=600; total=9999; expire=1950000000"
                ui_b64 = base64.b64encode(ui_val.encode("utf-8")).decode("ascii")
                res_ok = subprocess.run([sh, ctl, "install-raw", "sub_app", to_posix_path(new_yaml), ui_b64], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
                ok_obj = json.loads(res_ok.stdout.strip())
                self.assertTrue(ok_obj["ok"])
                self.assertEqual(ok_obj["profileId"], "sub_app")
                self.assertEqual(ok_obj["userinfo"], ui_val)
                self.assertIn("JP-01", (data_dir / "profiles" / "sub_app" / "raw.yaml").read_text(encoding="utf-8"))
                self.assertIn("JP-01", (data_dir / "runtime" / "config.yaml").read_text(encoding="utf-8"))
                self.assertEqual(len(reloads), 1)
                self.assertEqual(reloads[0]["path"], "/configs?force=true")
                self.assertEqual(reloads[0]["auth"], f"Bearer {secret}")
                reload_payload = json.loads(reloads[0]["body"])
                self.assertTrue(reload_payload["path"].endswith("/runtime/config.yaml"))

                # 4. Subsequent install-raw without userinfo_b64 preserves existing USERINFO
                res_keep = subprocess.run([sh, ctl, "install-raw", "sub_app", to_posix_path(new_yaml)], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(res_keep.returncode, 0, res_keep.stdout + res_keep.stderr)
                self.assertEqual(json.loads(res_keep.stdout.strip())["userinfo"], ui_val)

                # 5. set-mode while running sends PATCH /configs via nc fallback without curl
                res_mode = subprocess.run([sh, ctl, "set-mode", "global"], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(res_mode.returncode, 0, res_mode.stdout + res_mode.stderr)
                self.assertTrue(json.loads(res_mode.stdout.strip())["ok"])
                patch_calls = [r for r in reloads if r["method"] == "PATCH"]
                self.assertEqual(len(patch_calls), 1)
                self.assertEqual(patch_calls[0]["path"], "/configs")
                self.assertEqual(patch_calls[0]["auth"], f"Bearer {secret}")
                self.assertEqual(patch_calls[0]["body"], '{"mode":"global"}')
        finally:
            if msys_pid:
                subprocess.run([sh, "-c", f"kill -KILL {msys_pid} 2>/dev/null || :"], check=False)
            server.shutdown()
            server.server_close()

    def test_ensure_geodata_checks_data_mirror_fallback(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            mirror_dir = td_path / "mirror_clash"
            mirror_dir.mkdir()
            for fname in ("geoip.metadb", "geosite.dat", "ASN.mmdb"):
                (mirror_dir / fname).write_bytes(f"dummy-{fname}".encode("ascii"))

            env = os.environ.copy()
            env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
            env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
            env["MIHOMO_TPROXY_GEODATA_SRC"] = to_posix_path(td_path / "nonexistent_primary")
            env["MIHOMO_TPROXY_GEODATA_MIRROR_SRC"] = to_posix_path(mirror_dir)

            common_posix = to_posix_path(MODULE_DIR / "bin" / "common.sh")
            proc = subprocess.run(
                [sh, "-c", f'. "{common_posix}"; ensure_geodata'],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for fname in ("geoip.metadb", "geosite.dat", "ASN.mmdb"):
                target = data_dir / "runtime" / fname
                self.assertTrue(target.is_file(), f"Missing copied geodata {fname}")
                self.assertEqual(target.read_bytes(), f"dummy-{fname}".encode("ascii"))

    def test_config_merge_sniffer_ipv6_keepalive_and_dns_preservation(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        def run_merge(raw_yaml: str) -> str:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                raw_path = td_path / "raw.yaml"
                out_path = td_path / "config.yaml"
                raw_path.write_bytes(raw_yaml.encode("utf-8"))
                env = os.environ.copy()
                env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
                proc = subprocess.run(
                    [
                        sh,
                        to_posix_path(MODULE_DIR / "bin" / "config_merge.sh"),
                        to_posix_path(raw_path),
                        to_posix_path(out_path),
                        "rule",
                        "0123456789abcdef0123456789abcdef",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return out_path.read_text(encoding="utf-8")

        def parse_yaml_strict(text: str) -> dict | None:
            try:
                import yaml  # type: ignore
            except ImportError:
                return None

            class UniqueKeyLoader(yaml.SafeLoader):
                pass

            def construct_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
                mapping = {}
                for k_node, v_node in node.value:
                    key = loader.construct_object(k_node, deep=deep)
                    if key in mapping:
                        raise AssertionError(f"Duplicate YAML mapping key: {key!r}")
                    mapping[key] = loader.construct_object(v_node, deep=deep)
                return mapping

            UniqueKeyLoader.add_constructor(
                yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping
            )
            return yaml.load(text, Loader=UniqueKeyLoader)

        # Case 1: ipv6 omitted (defaults false), custom skip-domain (flow list),
        # keepalive/hidden proxy-groups (block + flow + hidden after lazy/interval),
        # dns proxy-server-nameserver + nameserver-policy without geosite:cn,private
        raw_default_v6 = (
            "sniffer:\n"
            "  enable: true\n"
            "  parse-pure-ip: true\n"
            "  override-destination: true\n"
            "  skip-domain: ['custom.example.com', '+.QQ.com', \"cn.example.com\"]\n"
            "dns:\n"
            "  enable: true\n"
            "  proxy-server-nameserver: [1.1.1.1, 223.5.5.5]\n"
            "  nameserver-policy:\n"
            "    '+.qq.com':\n"
            "      - 223.5.5.5\n"
            "      - 119.29.29.29\n"
            "    '+.mihoyo.com': [223.5.5.5, 119.29.29.29]\n"
            "    '+.single.example': 119.29.29.29\n"
            "proxies:\n"
            "  - name: 'NodeA'\n"
            "    type: direct\n"
            "proxy-groups:\n"
            "  - name: '阿里云-深圳-保活'\n"
            "    type: fallback\n"
            "    hidden: true\n"
            "    proxies:\n"
            "      - 'NodeA'\n"
            "    interval: 90\n"
            "    lazy: false\n"
            "  - name: '后台探测组'\n"
            "    type: fallback\n"
            "    interval: 90\n"
            "    lazy: false\n"
            "    hidden: true\n"
            "    proxies:\n"
            "      - 'NodeA'\n"
            "  - name: 'HK-KeepAlive'\n"
            "    type: url-test\n"
            "    interval: 120\n"
            "    lazy: false\n"
            "    proxies:\n"
            "      - 'NodeA'\n"
            "  - { name: 'US-keepalive', type: fallback, interval: 90, lazy: false, proxies: ['NodeA'] }\n"
            "  - { name: 'HiddenFlow', type: url-test, interval: 180, lazy: false, hidden: true, proxies: ['NodeA'] }\n"
            "  - name: '普通选择'\n"
            "    type: url-test\n"
            "    interval: 90\n"
            "    lazy: false\n"
            "    proxies:\n"
            "      - '阿里云-深圳-保活'\n"
            "      - 'NodeA'\n"
            "  - { name: 'VisibleFlow', type: url-test, interval: 150, lazy: false, hidden: false, proxies: ['NodeA'] }\n"
            "proxy-providers:\n"
            "  sub1:\n"
            "    type: http\n"
            "    interval: 120\n"
            "    health-check:\n"
            "      enable: true\n"
            "      interval: 90\n"
            "      lazy: false\n"
            "rules:\n"
            "  - MATCH,DIRECT\n"
        )
        merged1 = run_merge(raw_default_v6)
        self.assertIn("\nipv6: false\n", merged1)
        self.assertIn("\n  ipv6: false\n", merged1)
        self.assertIn("  parse-pure-ip: true\n", merged1)
        self.assertIn("  override-destination: false\n", merged1)
        self.assertIn("    HTTP:\n      ports: [80, 8080-8880]\n      override-destination: false\n", merged1)
        self.assertIn("    TLS:\n      ports: [443, 8443]\n      override-destination: true\n", merged1)
        self.assertIn("    QUIC:\n      ports: [443, 8443]\n      override-destination: false\n", merged1)

        for required_domain in (
            "custom.example.com",
            "cn.example.com",
            "Mijia Cloud",
            "+.push.apple.com",
            "+.lan",
            "+.local",
            "+.weixin.qq.com",
            "+.wechat.com",
            "+.weixin.com",
            "+.servicewechat.com",
            "+.wechatos.net",
            "+.wechatpay.cn",
            "+.weixinbridge.com",
            "+.weixinsxy.com",
            "+.qq.com.cn",
            "+.ftn5k.com",
            "+.tenpay.com",
            "+.tencent-cloud.net",
        ):
            self.assertIn(f"    - '{required_domain}'\n", merged1)
        # Pure image/avatar CDN domains removed from built-in fallback skip-domain so TLS SNI resolves in Shenzhen
        for removed_media_domain in ("+.qpic.cn", "+.qlogo.cn"):
            self.assertNotIn(f"    - '{removed_media_domain}'\n", merged1)
        # Case-insensitive dedup of +.QQ.com vs +.qq.com
        self.assertEqual(merged1.lower().count("    - '+.qq.com'\n"), 1)

        # Keepalive / hidden groups preserved verbatim; visible groups & proxy-providers still rewritten
        self.assertIn(
            "  - name: '阿里云-深圳-保活'\n    type: fallback\n    hidden: true\n    proxies:\n      - 'NodeA'\n    interval: 90\n    lazy: false\n",
            merged1,
        )
        self.assertIn(
            "  - name: '后台探测组'\n    type: fallback\n    interval: 90\n    lazy: false\n    hidden: true\n",
            merged1,
        )
        self.assertIn(
            "  - name: 'HK-KeepAlive'\n    type: url-test\n    interval: 120\n    lazy: false\n",
            merged1,
        )
        self.assertIn(
            "  - { name: 'US-keepalive', type: fallback, interval: 90, lazy: false, proxies: ['NodeA'] }\n",
            merged1,
        )
        self.assertIn(
            "  - { name: 'HiddenFlow', type: url-test, interval: 180, lazy: false, hidden: true, proxies: ['NodeA'] }\n",
            merged1,
        )
        self.assertIn(
            "  - name: '普通选择'\n    type: url-test\n    interval: 600\n    lazy: true\n",
            merged1,
        )
        self.assertIn(
            "  - { name: 'VisibleFlow', type: url-test, interval: 600, lazy: true, hidden: false, proxies: ['NodeA'] }\n",
            merged1,
        )
        self.assertIn("  sub1:\n    type: http\n    interval: 600\n", merged1)
        self.assertIn("      interval: 600\n      lazy: true\n", merged1)

        # DNS proxy-server-nameserver & nameserver-policy + fallback geosite:cn,private
        self.assertIn("  proxy-server-nameserver:\n    - 1.1.1.1\n    - 223.5.5.5\n", merged1)
        self.assertIn("    '+.qq.com':\n      - 223.5.5.5\n      - 119.29.29.29\n", merged1)
        self.assertIn("    '+.mihoyo.com':\n      - 223.5.5.5\n      - 119.29.29.29\n", merged1)
        self.assertIn("    '+.single.example':\n      - 119.29.29.29\n", merged1)
        self.assertIn(
            "    'geosite:cn,private':\n"
            "      - 223.5.5.5\n"
            "      - 119.29.29.29\n"
            "      - https://dns.alidns.com/dns-query\n"
            "      - https://doh.pub/dns-query\n",
            merged1,
        )
        parsed1 = parse_yaml_strict(merged1)
        if parsed1 is not None:
            self.assertFalse(parsed1["ipv6"])
            self.assertFalse(parsed1["dns"]["ipv6"])
            self.assertEqual(parsed1["dns"]["proxy-server-nameserver"], ["1.1.1.1", "223.5.5.5"])
            self.assertIn("geosite:cn,private", parsed1["dns"]["nameserver-policy"])

        # Case 2: explicit ipv6: "TRUE" # comment AND custom geosite:cn,private (must not duplicate key)
        raw_v6_true = (
            'ipv6: "TRUE" # enable ipv6\n'
            "dns:\n"
            "  enable: true\n"
            "  nameserver-policy:\n"
            "    'geosite:cn,private':\n"
            "      - 223.5.5.5\n"
            "    '+.example.cn':\n"
            "      - 119.29.29.29\n"
            "proxies: []\n"
            "rules:\n"
            "  - MATCH,DIRECT\n"
        )
        merged2 = run_merge(raw_v6_true)
        self.assertIn("\nipv6: true\n", merged2)
        self.assertIn("\n  ipv6: true\n", merged2)
        self.assertEqual(merged2.count("'geosite:cn,private':"), 1)
        self.assertIn("    'geosite:cn,private':\n      - 223.5.5.5\n", merged2)
        self.assertNotIn("https://doh.pub/dns-query", merged2)
        parsed2 = parse_yaml_strict(merged2)
        if parsed2 is not None:
            self.assertTrue(parsed2["ipv6"])
            self.assertTrue(parsed2["dns"]["ipv6"])
            self.assertEqual(parsed2["dns"]["nameserver-policy"]["geosite:cn,private"], ["223.5.5.5"])

    def test_config_merge_cn_return_clash_end_to_end(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        cn_return_sample = (
            "# Clash Meta / Clash Verge (Mihomo) 通用回国分流配置\n"
            "mixed-port: 7897\n"
            "allow-lan: true\n"
            'bind-address: "*"\n'
            "mode: rule\n"
            "log-level: info\n"
            "ipv6: false\n"
            "unified-delay: true\n"
            "tcp-concurrent: true\n"
            "\n"
            "sniffer:\n"
            "  enable: true\n"
            "  force-dns-mapping: true\n"
            "  parse-pure-ip: false\n"
            "  override-destination: false\n"
            "  sniff:\n"
            "    HTTP:\n"
            "      ports: [80, 8080-8880]\n"
            "      override-destination: false\n"
            "    TLS:\n"
            "      ports: [443, 8443]\n"
            "    QUIC:\n"
            "      ports: [443, 8443]\n"
            "  skip-domain:\n"
            '    - "Mijia Cloud"\n'
            '    - "+.push.apple.com"\n'
            '    - "+.lan"\n'
            '    - "+.local"\n'
            '    - "cn.example.com"\n'
            '    - "sub.example.com"\n'
            '    - "rd.example.com"\n'
            '    - "+.weixin.qq.com"\n'
            '    - "+.wechat.com"\n'
            '    - "+.weixin.com"\n'
            '    - "+.servicewechat.com"\n'
            '    - "+.wechatos.net"\n'
            '    - "+.wechatpay.cn"\n'
            '    - "+.weixinbridge.com"\n'
            '    - "+.weixinsxy.com"\n'
            '    - "+.qq.com"\n'
            '    - "+.tenpay.com"\n'
            '    - "+.tencent-cloud.net"\n'
            "\n"
            "dns:\n"
            "  enable: true\n"
            "  ipv6: false\n"
            "  enhanced-mode: fake-ip\n"
            "  fake-ip-range: 198.18.0.1/16\n"
            "  default-nameserver:\n"
            "    - 1.1.1.1\n"
            "    - 8.8.8.8\n"
            "    - 223.5.5.5\n"
            "  proxy-server-nameserver:\n"
            "    - 1.1.1.1\n"
            "    - 8.8.8.8\n"
            "    - 223.5.5.5\n"
            "  nameserver:\n"
            "    - https://cloudflare-dns.com/dns-query\n"
            "    - https://dns.google/dns-query\n"
            "  nameserver-policy:\n"
            '    "+.cn":\n'
            "      - 223.5.5.5\n"
            "      - 119.29.29.29\n"
            '    "+.qq.com":\n'
            "      - 223.5.5.5\n"
            "      - 119.29.29.29\n"
            '    "+.wechat.com":\n'
            "      - 223.5.5.5\n"
            "      - 119.29.29.29\n"
            "    # 国内游戏\n"
            '    "+.mihoyo.com": [223.5.5.5, 119.29.29.29]\n'
            '    "+.geetest.net": [223.5.5.5, 119.29.29.29]\n'
            "  fake-ip-filter:\n"
            '    - "*.lan"\n'
            "\n"
            "proxies:\n"
            '  - name: "阿里云-深圳"\n'
            "    type: hysteria2\n"
            "    server: cn.example.com\n"
            "    port: 38443\n"
            '    password: "__HY2_AUTH__"\n'
            "    sni: cn.example.com\n"
            "    skip-cert-verify: true\n"
            "    udp: true\n"
            "\n"
            "proxy-groups:\n"
            '  - name: "微信"\n'
            "    type: select\n"
            "    proxies:\n"
            '      - "阿里云-深圳"\n'
            "      - DIRECT\n"
            '  - name: "QQ"\n'
            "    type: select\n"
            "    proxies:\n"
            '      - "阿里云-深圳"\n'
            "      - DIRECT\n"
            "  # 后台隐形保活探测\n"
            '  - name: "阿里云-深圳-保活"\n'
            "    type: fallback\n"
            "    hidden: true\n"
            "    proxies:\n"
            '      - "阿里云-深圳"\n'
            '    url: "https://connectivitycheck.platform.hicloud.com/generate_204"\n'
            "    interval: 90\n"
            "    timeout: 5000\n"
            "    lazy: false\n"
            "\n"
            "rules:\n"
            "  - DOMAIN,cn.example.com,DIRECT\n"
            "  - DOMAIN-SUFFIX,qq.com,QQ\n"
            "  - DOMAIN-SUFFIX,wechat.com,微信\n"
            "  - MATCH,DIRECT\n"
        )

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            raw_path = td_path / "cn-return-clash.yaml"
            out_path = td_path / "config.yaml"
            raw_path.write_text(cn_return_sample, encoding="utf-8", newline="\n")

            env = os.environ.copy()
            env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
            proc = subprocess.run(
                [
                    sh,
                    to_posix_path(MODULE_DIR / "bin" / "config_merge.sh"),
                    to_posix_path(raw_path),
                    to_posix_path(out_path),
                    "rule",
                    "fedcba9876543210fedcba9876543210",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            merged = out_path.read_text(encoding="utf-8")

            self.assertIn("ipv6: false\n", merged)
            self.assertIn("  ipv6: false\n", merged)
            self.assertIn("  enhanced-mode: redir-host\n", merged)
            self.assertNotIn("enhanced-mode: fake-ip", merged)
            self.assertIn("  parse-pure-ip: true\n", merged)
            self.assertIn("  override-destination: false\n", merged)
            self.assertIn("    HTTP:\n      ports: [80, 8080-8880]\n      override-destination: false\n", merged)
            self.assertIn("    TLS:\n      ports: [443, 8443]\n      override-destination: true\n", merged)
            self.assertIn("    QUIC:\n      ports: [443, 8443]\n      override-destination: false\n", merged)
            self.assertIn("    - 'cn.example.com'\n", merged)
            self.assertIn("    - '+.weixin.qq.com'\n", merged)
            self.assertIn("    - '+.qq.com.cn'\n", merged)
            self.assertIn("    - '+.ftn5k.com'\n", merged)
            for media_dom in ("+.qpic.cn", "+.qlogo.cn"):
                self.assertNotIn(f"    - '{media_dom}'\n", merged)
            self.assertIn("  proxy-server-nameserver:\n    - 1.1.1.1\n    - 8.8.8.8\n    - 223.5.5.5\n", merged)
            self.assertIn("    '+.qq.com':\n      - 223.5.5.5\n      - 119.29.29.29\n", merged)
            self.assertIn("    '+.mihoyo.com':\n      - 223.5.5.5\n      - 119.29.29.29\n", merged)
            self.assertIn("    'geosite:cn,private':\n", merged)
            self.assertIn('  - name: "阿里云-深圳-保活"\n    type: fallback\n    hidden: true\n', merged)
            self.assertIn("    interval: 90\n    timeout: 5000\n    lazy: false\n", merged)

            try:
                import yaml  # type: ignore

                data = yaml.safe_load(merged)
                self.assertFalse(data["ipv6"])
                self.assertFalse(data["dns"]["ipv6"])
                self.assertTrue(data["sniffer"]["parse-pure-ip"])
                self.assertFalse(data["sniffer"]["override-destination"])
                self.assertFalse(data["sniffer"]["sniff"]["HTTP"]["override-destination"])
                self.assertTrue(data["sniffer"]["sniff"]["TLS"]["override-destination"])
                self.assertFalse(data["sniffer"]["sniff"]["QUIC"]["override-destination"])
                self.assertEqual(len(data["sniffer"]["skip-domain"]), 20)
                self.assertEqual(data["dns"]["proxy-server-nameserver"], ["1.1.1.1", "8.8.8.8", "223.5.5.5"])
                self.assertIn("+.qq.com", data["dns"]["nameserver-policy"])
                self.assertIn("+.mihoyo.com", data["dns"]["nameserver-policy"])
                self.assertIn("geosite:cn,private", data["dns"]["nameserver-policy"])
                ka_group = [g for g in data["proxy-groups"] if g["name"] == "阿里云-深圳-保活"][0]
                self.assertTrue(ka_group["hidden"])
                self.assertEqual(ka_group["interval"], 90)
                self.assertFalse(ka_group["lazy"])
            except ImportError:
                pass

    def test_tproxy_rules_respects_runtime_config_ipv6_toggle(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        def run_apply_with_config(cfg_content: str) -> tuple[int, list[str], list[str], list[str]]:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                data_dir = td_path / "data"
                runtime_dir = data_dir / "runtime"
                runtime_dir.mkdir(parents=True)
                (runtime_dir / "config.yaml").write_text(cfg_content, encoding="utf-8", newline="\n")

                stubs = td_path / "stubs"
                stubs.mkdir()
                v4_log = td_path / "v4.log"
                v6_log = td_path / "v6.log"
                ip_log = td_path / "ip.log"

                ipt_stub = stubs / "iptables"
                ipt_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(v4_log)}"\n'
                    'case " $* " in *" -D "*) exit 1 ;; esac\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip6t_stub = stubs / "ip6tables"
                ip6t_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(v6_log)}"\n'
                    'case " $* " in *" -D "*) exit 1 ;; esac\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip_stub = stubs / "ip"
                ip_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(ip_log)}"\n'
                    'if [ "$1" = "rule" ] && [ "$2" = "del" ]; then exit 1; fi\n'
                    'if [ "$1" = "-6" ] && [ "$2" = "rule" ] && [ "$3" = "del" ]; then exit 1; fi\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )

                env = os.environ.copy()
                env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
                env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
                env["MIHOMO_TPROXY_IPTABLES"] = to_posix_path(ipt_stub)
                env["MIHOMO_TPROXY_IP6TABLES"] = to_posix_path(ip6t_stub)
                env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
                env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))

                proc = subprocess.run(
                    [sh, to_posix_path(MODULE_DIR / "bin" / "tproxy_rules.sh"), "apply"],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                v4_lines = v4_log.read_text(encoding="utf-8").splitlines() if v4_log.exists() else []
                v6_lines = v6_log.read_text(encoding="utf-8").splitlines() if v6_log.exists() else []
                ip_lines = ip_log.read_text(encoding="utf-8").splitlines() if ip_log.exists() else []
                return proc.returncode, v4_lines, v6_lines, ip_lines

        # ipv6: false -> IPv4 applied, IPv6 cleaned but NOT re-applied
        rc_off, v4_off, v6_off, ip_off = run_apply_with_config("mode: rule\nipv6: false\n")
        self.assertEqual(rc_off, 0)
        self.assertIn("-w 5 -t mangle -I PREROUTING 1 -j MIHOMO_EXTERNAL", v4_off)
        self.assertFalse(any(" -N " in l or " -A " in l or " -I " in l for l in v6_off), v6_off)
        self.assertFalse(any(l.startswith("-6 rule add ") or l.startswith("-6 route replace ") for l in ip_off), ip_off)
        self.assertTrue(any(l.startswith("-6 rule del ") for l in ip_off))

        # ipv6: true -> IPv4 and IPv6 both applied
        rc_on, _, v6_on, ip_on = run_apply_with_config("mode: rule\nipv6: true # enabled\n")
        self.assertEqual(rc_on, 0)
        self.assertTrue(any("-t mangle -I PREROUTING 1 -j MIHOMO_EXTERNAL" in l for l in v6_on))
        self.assertTrue(any("-t mangle -A OUTPUT -j MIHOMO_LOCAL" in l for l in v6_on))
        self.assertTrue(any(l.startswith("-6 rule add ") for l in ip_on))
        self.assertTrue(any(l.startswith("-6 route replace ") for l in ip_on))

    def test_tproxy_rules_quic_reject_for_qq_tim_wechat_and_bypass_exclusion(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        def run_rules(action: str, ipv6_enabled: bool, bypass_pkgs: list[str]) -> tuple[int, list[str], list[str]]:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                data_dir = td_path / "data"
                runtime_dir = data_dir / "runtime"
                state_dir = data_dir / "state"
                runtime_dir.mkdir(parents=True)
                state_dir.mkdir(parents=True)
                (runtime_dir / "config.yaml").write_text(
                    f"mode: rule\nipv6: {'true' if ipv6_enabled else 'false'}\n",
                    encoding="utf-8",
                    newline="\n",
                )
                (state_dir / "bypass_packages.txt").write_text(
                    "\n".join(bypass_pkgs) + ("\n" if bypass_pkgs else ""),
                    encoding="utf-8",
                    newline="\n",
                )
                pkgs_list = td_path / "packages.list"
                pkgs_list.write_text(
                    "com.tencent.mobileqq 10201 0 /data/user/0/com.tencent.mobileqq default:targetSdkVersion=34\n"
                    "com.tencent.mm 10202 0 /data/user/0/com.tencent.mm default:targetSdkVersion=34\n"
                    "com.tencent.tim 10203 0 /data/user/0/com.tencent.tim default:targetSdkVersion=34\n"
                    "com.example.other 10300 0 /data/user/0/com.example.other default:targetSdkVersion=34\n",
                    encoding="utf-8",
                    newline="\n",
                )

                stubs = td_path / "stubs"
                stubs.mkdir()
                v4_log = td_path / "v4.log"
                v6_log = td_path / "v6.log"

                ipt_stub = stubs / "iptables"
                ipt_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(v4_log)}"\n'
                    'case " $* " in *" -D "*) exit 1 ;; esac\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip6t_stub = stubs / "ip6tables"
                ip6t_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(v6_log)}"\n'
                    'case " $* " in *" -D "*) exit 1 ;; esac\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip_stub = stubs / "ip"
                ip_stub.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = "rule" ] && [ "$2" = "del" ]; then exit 1; fi\n'
                    'if [ "$1" = "-6" ] && [ "$2" = "rule" ] && [ "$3" = "del" ]; then exit 1; fi\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )

                env = os.environ.copy()
                env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
                env["MIHOMO_TPROXY_BUSYBOX"] = "/nonexistent/busybox"
                env["MIHOMO_TPROXY_IPTABLES"] = to_posix_path(ipt_stub)
                env["MIHOMO_TPROXY_IP6TABLES"] = to_posix_path(ip6t_stub)
                env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
                env["MIHOMO_TPROXY_PACKAGES_LIST"] = to_posix_path(pkgs_list)
                env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))

                proc = subprocess.run(
                    [sh, to_posix_path(MODULE_DIR / "bin" / "tproxy_rules.sh"), action],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                v4_lines = v4_log.read_text(encoding="utf-8").splitlines() if v4_log.exists() else []
                v6_lines = v6_log.read_text(encoding="utf-8").splitlines() if v6_log.exists() else []
                return proc.returncode, v4_lines, v6_lines

        # 1. apply with ipv6=false and com.tencent.tim bypassed
        rc_v4, v4_lines, v6_lines = run_rules("apply", ipv6_enabled=False, bypass_pkgs=["com.tencent.tim"])
        self.assertEqual(rc_v4, 0)
        v4_joined = "\n".join(v4_lines)
        self.assertIn("-t filter -N MIHOMO_QUIC", v4_joined)
        self.assertIn("-t filter -A MIHOMO_QUIC -m owner --uid-owner 10201 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable", v4_joined)
        self.assertIn("-t filter -A MIHOMO_QUIC -m owner --uid-owner 10202 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable", v4_joined)
        self.assertIn("-t filter -I OUTPUT 1 -j MIHOMO_QUIC", v4_joined)
        # Bypassed TIM (10203) and unrelated app (10300) must NOT be added to MIHOMO_QUIC
        self.assertNotIn("MIHOMO_QUIC -m owner --uid-owner 10203", v4_joined)
        self.assertNotIn("MIHOMO_QUIC -m owner --uid-owner 10300", v4_joined)
        # Only UDP 443 is rejected; voice/video UDP ports untouched
        quic_add_lines = [l for l in v4_lines if "-A MIHOMO_QUIC " in l]
        self.assertEqual(len(quic_add_lines), 2)
        for qline in quic_add_lines:
            self.assertIn("-p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable", qline)
        # IPv6 disabled -> no IPv6 MIHOMO_QUIC added
        self.assertFalse(any("-N MIHOMO_QUIC" in l or "-A MIHOMO_QUIC" in l for l in v6_lines))

        # 2. apply with ipv6=true -> symmetric IPv6 MIHOMO_QUIC with icmp6-port-unreachable
        rc_v6, _, v6_on_lines = run_rules("apply", ipv6_enabled=True, bypass_pkgs=["com.tencent.tim"])
        self.assertEqual(rc_v6, 0)
        v6_on_joined = "\n".join(v6_on_lines)
        self.assertIn("-t filter -N MIHOMO_QUIC", v6_on_joined)
        self.assertIn("-t filter -A MIHOMO_QUIC -m owner --uid-owner 10201 -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable", v6_on_joined)
        self.assertIn("-t filter -A MIHOMO_QUIC -m owner --uid-owner 10202 -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable", v6_on_joined)
        self.assertIn("-t filter -I OUTPUT 1 -j MIHOMO_QUIC", v6_on_joined)
        self.assertNotIn("MIHOMO_QUIC -m owner --uid-owner 10203", v6_on_joined)

        # 3. clear removes filter OUTPUT MIHOMO_QUIC symmetrically for IPv4 & IPv6
        rc_clr, clr_v4, clr_v6 = run_rules("clear", ipv6_enabled=True, bypass_pkgs=[])
        self.assertEqual(rc_clr, 0)
        for clr_lines in (clr_v4, clr_v6):
            joined = "\n".join(clr_lines)
            self.assertIn("-t filter -D OUTPUT -j MIHOMO_QUIC", joined)
            self.assertIn("-t filter -F MIHOMO_QUIC", joined)
            self.assertIn("-t filter -X MIHOMO_QUIC", joined)

    def test_tproxy_ctl_switch_profile_and_install_raw_sync_ipv6_rules(self) -> None:
        sh = find_posix_sh()
        if not sh:
            self.skipTest("No POSIX sh available on host")

        reloads: list[str] = []

        class ReloadHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_PUT(self) -> None:
                clen = int(self.headers.get("Content-Length", "0"))
                reloads.append(self.rfile.read(clen).decode("utf-8", errors="replace"))
                self.send_response(204)
                self.send_header("Connection", "close")
                self.end_headers()

        server = HTTPServer(("127.0.0.1", 0), ReloadHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        msys_pid = ""
        try:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                data_dir = td_path / "data"
                stubs = td_path / "stubs"
                stubs.mkdir()
                v6_log = td_path / "v6.log"
                ip_log = td_path / "ip.log"

                nc_py = stubs / "nc_bridge.py"
                nc_py.write_text(
                    "import socket, sys\n"
                    "args = sys.argv[1:]\n"
                    "timeout = 5.0\n"
                    "i = 0\n"
                    "while i < len(args):\n"
                    "    if args[i] == '-w' and i + 1 < len(args):\n"
                    "        timeout = float(args[i + 1]); i += 2\n"
                    "    else:\n"
                    "        break\n"
                    "host, port = args[i], int(args[i + 1])\n"
                    "data = sys.stdin.buffer.read()\n"
                    "with socket.create_connection((host, port), timeout=timeout) as s:\n"
                    "    s.settimeout(timeout)\n"
                    "    if data:\n"
                    "        s.sendall(data)\n"
                    "    s.shutdown(socket.SHUT_WR)\n"
                    "    while True:\n"
                    "        chunk = s.recv(4096)\n"
                    "        if not chunk:\n"
                    "            break\n"
                    "        sys.stdout.buffer.write(chunk)\n"
                    "    sys.stdout.buffer.flush()\n",
                    encoding="utf-8",
                    newline="\n",
                )
                py_posix = to_posix_path(Path(sys.executable))
                busybox_stub = stubs / "busybox"
                busybox_stub.write_text(
                    "#!/bin/sh\n"
                    'cmd="$1"; shift\n'
                    'case "$cmd" in\n'
                    f'  nc) exec "{py_posix}" "{to_posix_path(nc_py)}" "$@" ;;\n'
                    '  awk) exec awk "$@" ;;\n'
                    '  base64) exec base64 "$@" ;;\n'
                    '  hexdump) exit 1 ;;\n'
                    '  *) exec "$cmd" "$@" ;;\n'
                    "esac\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ipt_stub = stubs / "iptables"
                ipt_stub.write_text(
                    "#!/bin/sh\n"
                    'case " $* " in *" -D "*) exit 1 ;; esac\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip6t_stub = stubs / "ip6tables"
                ip6t_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(v6_log)}"\n'
                    'case " $* " in *" -D "*) exit 1 ;; esac\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                ip_stub = stubs / "ip"
                ip_stub.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{to_posix_path(ip_log)}"\n'
                    'if [ "$1" = "rule" ] && [ "$2" = "del" ]; then exit 1; fi\n'
                    'if [ "$1" = "-6" ] && [ "$2" = "rule" ] && [ "$3" = "del" ]; then exit 1; fi\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                mihomo_stub = stubs / "mihomo"
                mihomo_stub.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = "-t" ]; then exit 0; fi\n'
                    'if [ "$1" = "-v" ]; then echo "Mihomo Meta v1.19.36 linux arm64"; exit 0; fi\n'
                    "sleep 30\n",
                    encoding="utf-8",
                    newline="\n",
                )

                env = os.environ.copy()
                env["MIHOMO_TPROXY_DATA_DIR"] = to_posix_path(data_dir)
                env["MIHOMO_TPROXY_BUSYBOX"] = to_posix_path(busybox_stub)
                env["MIHOMO_TPROXY_CURL"] = ""
                env["MIHOMO_TPROXY_API_PORT"] = str(port)
                env["MIHOMO_TPROXY_IPTABLES"] = to_posix_path(ipt_stub)
                env["MIHOMO_TPROXY_IP6TABLES"] = to_posix_path(ip6t_stub)
                env["MIHOMO_TPROXY_IP"] = to_posix_path(ip_stub)
                env["MIHOMO_TPROXY_BIN"] = to_posix_path(mihomo_stub)
                env["MIHOMO_TPROXY_SH"] = to_posix_path(Path(sh))
                env["MIHOMO_TPROXY_NO_BROADCAST"] = "1"

                ctl = to_posix_path(MODULE_DIR / "bin" / "tproxy_ctl.sh")

                # Seed two profiles: sub_v4 (ipv6: false) and sub_v6 (ipv6: true)
                for pid, label, v6_flag in (("sub_v4", "IPv4Only", "false"), ("sub_v6", "DualStack", "true")):
                    nb64 = base64.b64encode(label.encode("utf-8")).decode("ascii")
                    ub64 = base64.b64encode(f"https://example.com/{pid}".encode("utf-8")).decode("ascii")
                    subprocess.run([sh, ctl, "save-profile", pid, nb64, ub64], capture_output=True, text=True, env=env, check=True)
                    (data_dir / "profiles" / pid / "raw.yaml").write_text(
                        f"ipv6: {v6_flag}\nproxies: []\nrules:\n  - MATCH,DIRECT\n",
                        encoding="utf-8",
                        newline="\n",
                    )

                pid_out = subprocess.run(
                    [sh, "-c", f'"{to_posix_path(mihomo_stub)}" </dev/null >/dev/null 2>&1 & echo $!'],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                msys_pid = pid_out.stdout.strip()
                (data_dir / "state" / "mihomo.pid").write_text(f"{msys_pid}\n", encoding="utf-8", newline="\n")

                # 1. Switch to ipv6: false profile -> reload + apply rules without IPv6 TPROXY
                res_v4 = subprocess.run([sh, ctl, "switch-profile", "sub_v4"], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(res_v4.returncode, 0, res_v4.stdout + res_v4.stderr)
                self.assertTrue(json.loads(res_v4.stdout.strip())["ok"])
                v6_after_v4 = v6_log.read_text(encoding="utf-8").splitlines()
                ip_after_v4 = ip_log.read_text(encoding="utf-8").splitlines()
                self.assertFalse(any(" -A " in l or " -I " in l for l in v6_after_v4), v6_after_v4)
                self.assertFalse(any(l.startswith("-6 rule add ") for l in ip_after_v4), ip_after_v4)

                # 2. Switch to ipv6: true profile -> reload + apply rules WITH IPv6 TPROXY
                v6_log.write_text("", encoding="utf-8")
                ip_log.write_text("", encoding="utf-8")
                res_v6 = subprocess.run([sh, ctl, "switch-profile", "sub_v6"], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(res_v6.returncode, 0, res_v6.stdout + res_v6.stderr)
                self.assertTrue(json.loads(res_v6.stdout.strip())["ok"])
                v6_after_v6 = v6_log.read_text(encoding="utf-8").splitlines()
                ip_after_v6 = ip_log.read_text(encoding="utf-8").splitlines()
                self.assertTrue(any("-t mangle -A OUTPUT -j MIHOMO_LOCAL" in l for l in v6_after_v6))
                self.assertTrue(any(l.startswith("-6 rule add ") for l in ip_after_v6))

                # 3. install-raw updates active sub_v6 to ipv6: false -> reload + re-apply clears IPv6 rules
                v6_log.write_text("", encoding="utf-8")
                ip_log.write_text("", encoding="utf-8")
                updated_raw = td_path / "updated_v4.yaml"
                updated_raw.write_text("ipv6: false\nproxies: []\nrules:\n  - MATCH,DIRECT\n", encoding="utf-8", newline="\n")
                res_inst = subprocess.run(
                    [sh, ctl, "install-raw", "sub_v6", to_posix_path(updated_raw)],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(res_inst.returncode, 0, res_inst.stdout + res_inst.stderr)
                self.assertTrue(json.loads(res_inst.stdout.strip())["ok"])
                v6_after_inst = v6_log.read_text(encoding="utf-8").splitlines()
                ip_after_inst = ip_log.read_text(encoding="utf-8").splitlines()
                self.assertFalse(any(" -A " in l or " -I " in l for l in v6_after_inst), v6_after_inst)
                self.assertFalse(any(l.startswith("-6 rule add ") for l in ip_after_inst), ip_after_inst)
                self.assertTrue(any(l.startswith("-6 rule del ") for l in ip_after_inst))
                self.assertEqual(len(reloads), 3)
        finally:
            if msys_pid:
                subprocess.run([sh, "-c", f"kill -KILL {msys_pid} 2>/dev/null || :"], check=False)
            server.shutdown()
            server.server_close()


class TestBuiltArtifacts(unittest.TestCase):
    def test_dist_zip_and_apk_structure_permissions_and_headers(self) -> None:
        self.assertTrue(DIST_ZIP.is_file(), f"Missing built module zip: {DIST_ZIP}")
        self.assertTrue(DIST_APK.is_file(), f"Missing built companion apk: {DIST_APK}")

        expected = {
            "module.prop",
            "customize.sh",
            "service.sh",
            "uninstall.sh",
            "action.sh",
            "bin/common.sh",
            "bin/config_merge.sh",
            "bin/tproxy_rules.sh",
            "bin/tproxy_guard.sh",
            "bin/tproxy_ctl.sh",
            "bin/mihomo",
            "bin/hyper_tproxy_app.apk",
        }

        with ZipFile(DIST_ZIP, "r") as zf:
            names = set(zf.namelist())
            self.assertEqual(names, expected)
            for name in names:
                self.assertNotIn("\\", name)
                info = zf.getinfo(name)
                mode = (info.external_attr >> 16) & 0o777
                raw = zf.read(name)
                if name.endswith(".sh"):
                    self.assertEqual(mode, 0o755, f"Expected 0755 for {name}, got {oct(mode)}")
                    self.assertNotIn(b"\r", raw, f"CRLF found inside ZIP entry {name}")
                elif name == "bin/mihomo":
                    self.assertEqual(mode, 0o755)
                    self.assertEqual(raw[:4], b"\x7fELF")
                    self.assertEqual(raw[4], 2)  # ELF64
                    self.assertEqual(struct.unpack("<H", raw[18:20])[0], 183)  # AArch64
                elif name == "bin/hyper_tproxy_app.apk":
                    self.assertEqual(mode, 0o644)
                    self.assertTrue(raw.startswith(b"PK\x03\x04"))
                    self.assertEqual(raw, DIST_APK.read_bytes())
                else:
                    self.assertEqual(mode, 0o644)
                    self.assertNotIn(b"\r", raw)

        with ZipFile(DIST_APK, "r") as apk:
            apk_names = set(apk.namelist())
            self.assertIn("AndroidManifest.xml", apk_names)
            self.assertTrue(any(n.startswith("classes") and n.endswith(".dex") for n in apk_names))


if __name__ == "__main__":
    unittest.main()
