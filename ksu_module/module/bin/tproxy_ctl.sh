#!/system/bin/sh
# Control CLI for mihomo_tproxy_ksu (single-line JSON stdout protocol)

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/common.sh"

trap 'release_lock' EXIT INT TERM

emit_error() {
    _code="$1"
    _msg="$2"
    _ec=$(json_escape "$_code")
    _em=$(json_escape "$_msg")
    printf '{"ok":false,"error":"%s","message":"%s"}\n' "$_ec" "$_em"
}

stop_guard_and_mihomo() {
    _spawn_gpid="${1:-}"
    _gpid=$(guard_pid 2>/dev/null || printf '%s' "$_spawn_gpid")
    if [ -n "$_gpid" ] && kill -0 "$_gpid" 2>/dev/null; then
        kill -TERM "$_gpid" 2>/dev/null || :
        _i=0
        while [ "$_i" -lt 10 ]; do
            kill -0 "$_gpid" 2>/dev/null || break
            _i=$((_i + 1))
            sleep_short
        done
        if kill -0 "$_gpid" 2>/dev/null; then
            kill -KILL "$_gpid" 2>/dev/null || :
        fi
    fi

    if _pid=$(mihomo_pid 2>/dev/null); then
        kill -TERM "$_pid" 2>/dev/null || :
        _i=0
        while [ "$_i" -lt 10 ]; do
            kill -0 "$_pid" 2>/dev/null || break
            _i=$((_i + 1))
            sleep_short
        done
        if kill -0 "$_pid" 2>/dev/null; then
            kill -KILL "$_pid" 2>/dev/null || :
        fi
    fi
}

get_active_profile_id() {
    if [ -r "$ACTIVE_PROFILE_FILE" ]; then
        _id=$(tr -d ' \t\r\n' <"$ACTIVE_PROFILE_FILE" 2>/dev/null)
        if is_valid_profile_id "$_id" && [ -d "$PROFILES_DIR/$_id" ]; then
            printf '%s' "$_id"
            return 0
        fi
    fi
    return 0
}

get_profile_name() {
    _pid="$1"
    [ -n "$_pid" ] || return 0
    _n=$(read_meta_field "$PROFILES_DIR/$_pid/meta.env" "NAME")
    if [ -n "$_n" ]; then
        printf '%s' "$_n"
    else
        printf '%s' "$_pid"
    fi
}

print_status_json() {
    ensure_dirs >/dev/null 2>&1 || :
    _pid=0
    _running="false"
    if _p=$(mihomo_pid 2>/dev/null); then
        _pid="$_p"
        _running="true"
    fi
    _rules="false"
    if "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" status >/dev/null 2>&1; then
        _rules="true"
    fi
    _tun="false"
    if is_tun_present; then
        _tun="true"
    fi
    _mode=$(get_mode)
    _ap_id=$(get_active_profile_id)
    _ap_name=""
    if [ -n "$_ap_id" ]; then
        _ap_name=$(get_profile_name "$_ap_id")
    fi
    _ver=$(get_core_version)
    _bcount=$(count_bypass_packages)

    printf '{"ok":true,"running":%s,"pid":%s,"rulesActive":%s,"tunPresent":%s,"apiPort":%s,"mode":"%s","activeProfileId":"%s","activeProfileName":"%s","coreVersion":"%s","bypassCount":%s}\n' \
        "$_running" \
        "$_pid" \
        "$_rules" \
        "$_tun" \
        "$API_PORT" \
        "$(json_escape "$_mode")" \
        "$(json_escape "$_ap_id")" \
        "$(json_escape "$_ap_name")" \
        "$(json_escape "$_ver")" \
        "$_bcount"
}

validate_config() {
    _cfg="$1"
    "$MIHOMO_BIN" -t -d "$RUNTIME_DIR" -f "$_cfg" >"$LOGS_DIR/validate.log" 2>&1
}

summarize_validate_error() {
    if [ -r "$LOGS_DIR/validate.log" ]; then
        _line=$(tail -n 3 "$LOGS_DIR/validate.log" 2>/dev/null | tr '\n' ' ' | cut -c 1-220)
        if [ -n "$_line" ]; then
            printf '%s' "$_line"
            return 0
        fi
    fi
    printf '未知配置错误'
}

reload_running_config() {
    _secret="$1"
    _cfg_path="$2"
    _esc_path=$(json_escape "$_cfg_path")
    mihomo_local_http "PUT" "/configs?force=true" "$_secret" "{\"path\":\"$_esc_path\"}" 8
}

cmd_start() {
    ensure_dirs || { emit_error "INIT_FAILED" "无法初始化模块数据目录"; exit 1; }
    if ! is_mihomo_running && "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" status >/dev/null 2>&1; then
        "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :
    fi
    if is_tun_present; then
        emit_error "TUN_ACTIVE" "检测到 Clash Meta VPN (tun0) 仍在运行，请先关闭后再开启透明代理"
        exit 2
    fi

    _ap_id=$(get_active_profile_id)
    if [ -z "$_ap_id" ] || [ ! -s "$PROFILES_DIR/$_ap_id/raw.yaml" ]; then
        emit_error "NO_PROFILE" "尚未配置订阅，请长按磁贴进入面板导入或添加订阅"
        exit 3
    fi

    if [ ! -x "$MIHOMO_BIN" ]; then
        emit_error "NO_BINARY" "Mihomo 内核文件缺失或无执行权限"
        exit 4
    fi

    _secret=$(ensure_secret) || { emit_error "SECRET_FAILED" "无法生成 API 鉴权密钥"; exit 1; }
    ensure_geodata
    _mode=$(get_mode)

    if is_mihomo_running; then
        rm -f "$STOP_FLAG_FILE"
        if ! "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" status >/dev/null 2>&1; then
            "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" apply >/dev/null 2>&1 || {
                emit_error "RULES_FAILED" "重新应用 TPROXY 规则失败"
                exit 6
            }
        fi
        printf '1\n' >"$AUTOSTART_FILE"
        chmod 600 "$AUTOSTART_FILE" 2>/dev/null || :
        notify_tile_sync
        print_status_json
        return 0
    fi

    # Clean up any stale guard process before starting fresh
    if _stale_gpid=$(guard_pid 2>/dev/null); then
        : >"$STOP_FLAG_FILE"
        stop_guard_and_mihomo "$_stale_gpid"
    fi
    rm -f "$GUARD_PID_FILE" "$PID_FILE" "$STOP_FLAG_FILE"

    if ! "$SH_BIN" "$SCRIPT_DIR/config_merge.sh" "$PROFILES_DIR/$_ap_id/raw.yaml" "$RUNTIME_DIR/config.yaml" "$_mode" "$_secret" >/dev/null 2>&1; then
        emit_error "MERGE_FAILED" "合并订阅配置失败"
        exit 4
    fi

    if ! validate_config "$RUNTIME_DIR/config.yaml"; then
        _reason=$(summarize_validate_error)
        emit_error "INVALID_CONFIG" "配置校验失败：$_reason"
        exit 4
    fi

    printf '1\n' >"$AUTOSTART_FILE"
    chmod 600 "$AUTOSTART_FILE" 2>/dev/null || :

    "$SH_BIN" "$SCRIPT_DIR/tproxy_guard.sh" </dev/null >/dev/null 2>&1 &
    _guard_spawn_pid=$!

    _ready=0
    _i=0
    while [ "$_i" -lt 30 ]; do
        if mihomo_pid >/dev/null 2>&1; then
            if mihomo_local_http "GET" "/version" "$_secret" "" 1; then
                _ready=1
                break
            fi
        elif ! kill -0 "$_guard_spawn_pid" 2>/dev/null; then
            break
        fi
        _i=$((_i + 1))
        sleep_short
    done

    if [ "$_ready" -ne 1 ]; then
        : >"$STOP_FLAG_FILE"
        printf '0\n' >"$AUTOSTART_FILE"
        chmod 600 "$AUTOSTART_FILE" 2>/dev/null || :
        "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :
        stop_guard_and_mihomo "$_guard_spawn_pid"
        rm -f "$PID_FILE" "$GUARD_PID_FILE" "$STOP_FLAG_FILE"
        emit_error "START_TIMEOUT" "Mihomo 内核未能正常启动，请检查订阅配置或日志"
        exit 5
    fi

    if ! "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" apply >/dev/null 2>&1 || ! is_mihomo_running; then
        : >"$STOP_FLAG_FILE"
        printf '0\n' >"$AUTOSTART_FILE"
        chmod 600 "$AUTOSTART_FILE" 2>/dev/null || :
        "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :
        stop_guard_and_mihomo "$_guard_spawn_pid"
        rm -f "$PID_FILE" "$GUARD_PID_FILE" "$STOP_FLAG_FILE"
        emit_error "RULES_FAILED" "应用 TPROXY 防火墙规则失败，已自动回滚并恢复直连"
        exit 6
    fi

    notify_tile_sync
    print_status_json
}

cmd_stop() {
    ensure_dirs >/dev/null 2>&1 || :
    : >"$STOP_FLAG_FILE"
    chmod 600 "$STOP_FLAG_FILE" 2>/dev/null || :
    printf '0\n' >"$AUTOSTART_FILE"
    chmod 600 "$AUTOSTART_FILE" 2>/dev/null || :

    "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" clear >/dev/null 2>&1 || :

    stop_guard_and_mihomo ""
    rm -f "$PID_FILE" "$GUARD_PID_FILE" "$STOP_FLAG_FILE"
    notify_tile_sync
    print_status_json
}

cmd_set_mode() {
    _mode="${1:-}"
    case "$_mode" in
        rule|global|direct) ;;
        *) emit_error "INVALID_MODE" "仅支持 rule / global / direct 模式"; exit 1 ;;
    esac
    ensure_dirs || { emit_error "INIT_FAILED" "无法写入模式"; exit 1; }
    printf '%s\n' "$_mode" >"$MODE_FILE"
    chmod 600 "$MODE_FILE" 2>/dev/null || :
    if is_mihomo_running; then
        _secret=$(ensure_secret)
        if ! mihomo_local_http "PATCH" "/configs" "$_secret" "{\"mode\":\"$_mode\"}" 5; then
            emit_error "API_ERROR" "模式已保存，但热更新运行中内核失败"
            exit 1
        fi
    fi
    notify_tile_sync
    printf '{"ok":true,"mode":"%s"}\n' "$_mode"
}

cmd_switch_profile() {
    _id="${1:-}"
    if ! is_valid_profile_id "$_id"; then
        emit_error "INVALID_ID" "订阅 ID 格式非法"
        exit 1
    fi
    if [ ! -s "$PROFILES_DIR/$_id/raw.yaml" ]; then
        emit_error "NOT_FOUND" "未找到对应的订阅配置文件，请先刷新订阅"
        exit 1
    fi
    ensure_dirs || { emit_error "INIT_FAILED" "无法初始化目录"; exit 1; }
    _secret=$(ensure_secret) || { emit_error "SECRET_FAILED" "无法读取 API 密钥"; exit 1; }
    ensure_geodata
    _mode=$(get_mode)
    _tmp_cfg="$RUNTIME_DIR/config.yaml.switch.$$"

    if ! "$SH_BIN" "$SCRIPT_DIR/config_merge.sh" "$PROFILES_DIR/$_id/raw.yaml" "$_tmp_cfg" "$_mode" "$_secret" >/dev/null 2>&1; then
        rm -f "$_tmp_cfg"
        emit_error "MERGE_FAILED" "合并新订阅配置失败"
        exit 1
    fi
    if [ -x "$MIHOMO_BIN" ] && ! validate_config "$_tmp_cfg"; then
        _reason=$(summarize_validate_error)
        rm -f "$_tmp_cfg"
        emit_error "INVALID_CONFIG" "新订阅配置校验失败：$_reason"
        exit 1
    fi
    mv -f "$_tmp_cfg" "$RUNTIME_DIR/config.yaml"
    chmod 600 "$RUNTIME_DIR/config.yaml" 2>/dev/null || :
    printf '%s\n' "$_id" >"$ACTIVE_PROFILE_FILE"
    chmod 600 "$ACTIVE_PROFILE_FILE" 2>/dev/null || :

    if is_mihomo_running; then
        if ! reload_running_config "$_secret" "$RUNTIME_DIR/config.yaml"; then
            emit_error "RELOAD_FAILED" "订阅已切换，但热重载运行中内核失败"
            exit 1
        fi
        "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" apply >/dev/null 2>&1 || :
    fi
    _name=$(get_profile_name "$_id")
    notify_tile_sync
    printf '{"ok":true,"activeProfileId":"%s","activeProfileName":"%s"}\n' \
        "$(json_escape "$_id")" "$(json_escape "$_name")"
}

finalize_profile_raw() {
    _fp_id="$1"
    _fp_raw_tmp="$2"
    _fp_userinfo="$3"
    _fp_meta="$PROFILES_DIR/$_fp_id/meta.env"
    _fp_cfg_tmp="$RUNTIME_DIR/config.yaml.refresh.$$"
    rm -f "$_fp_cfg_tmp"

    _fp_secret=$(ensure_secret) || { rm -f "$_fp_raw_tmp"; emit_error "SECRET_FAILED" "无法读取 API 密钥"; exit 1; }
    ensure_geodata
    _fp_mode=$(get_mode)

    if ! "$SH_BIN" "$SCRIPT_DIR/config_merge.sh" "$_fp_raw_tmp" "$_fp_cfg_tmp" "$_fp_mode" "$_fp_secret" >/dev/null 2>&1; then
        rm -f "$_fp_raw_tmp" "$_fp_cfg_tmp"
        emit_error "MERGE_FAILED" "订阅配置合并失败，已保留原配置"
        exit 1
    fi

    if [ -x "$MIHOMO_BIN" ] && ! validate_config "$_fp_cfg_tmp"; then
        _fp_reason=$(summarize_validate_error)
        rm -f "$_fp_raw_tmp" "$_fp_cfg_tmp"
        emit_error "INVALID_SUBSCRIPTION" "下载的订阅配置校验失败（已保留原配置）：$_fp_reason"
        exit 1
    fi

    if [ -z "$_fp_userinfo" ]; then
        _fp_userinfo=$(read_meta_field "$_fp_meta" "USERINFO")
    fi

    _fp_name=$(read_meta_field "$_fp_meta" "NAME")
    [ -n "$_fp_name" ] || _fp_name="$_fp_id"
    _fp_url=$(read_meta_field "$_fp_meta" "URL")
    _fp_now_sec=$(date +%s 2>/dev/null | tr -dc '0-9')
    [ -n "$_fp_now_sec" ] || _fp_now_sec=0
    _fp_now_ms="${_fp_now_sec}000"

    mv -f "$_fp_raw_tmp" "$PROFILES_DIR/$_fp_id/raw.yaml"
    chmod 600 "$PROFILES_DIR/$_fp_id/raw.yaml" 2>/dev/null || :
    write_meta_file "$_fp_meta" "$_fp_name" "$_fp_url" "$_fp_now_ms" "$_fp_userinfo"

    _fp_active_id=$(get_active_profile_id)
    if [ -z "$_fp_active_id" ]; then
        printf '%s\n' "$_fp_id" >"$ACTIVE_PROFILE_FILE"
        chmod 600 "$ACTIVE_PROFILE_FILE" 2>/dev/null || :
        _fp_active_id="$_fp_id"
    fi

    if [ "$_fp_id" = "$_fp_active_id" ]; then
        mv -f "$_fp_cfg_tmp" "$RUNTIME_DIR/config.yaml"
        chmod 600 "$RUNTIME_DIR/config.yaml" 2>/dev/null || :
        if is_mihomo_running; then
            if reload_running_config "$_fp_secret" "$RUNTIME_DIR/config.yaml"; then
                "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" apply >/dev/null 2>&1 || :
                notify_tile_sync
            fi
        fi
    else
        rm -f "$_fp_cfg_tmp"
    fi

    printf '{"ok":true,"profileId":"%s","updatedAt":%s,"userinfo":"%s"}\n' \
        "$(json_escape "$_fp_id")" "$_fp_now_ms" "$(json_escape "$_fp_userinfo")"
}

cmd_refresh() {
    ensure_dirs || { emit_error "INIT_FAILED" "无法初始化目录"; exit 1; }
    _id="${1:-}"
    if [ -z "$_id" ]; then
        _id=$(get_active_profile_id)
    fi
    if ! is_valid_profile_id "$_id" || [ ! -d "$PROFILES_DIR/$_id" ]; then
        emit_error "NO_PROFILE" "未找到需要刷新的订阅"
        exit 1
    fi
    _meta="$PROFILES_DIR/$_id/meta.env"
    _url=$(read_meta_field "$_meta" "URL")
    if [ -z "$_url" ]; then
        emit_error "NO_URL" "当前订阅为本地导入文件，未包含可刷新的订阅链接"
        exit 1
    fi

    _raw_tmp="$PROFILES_DIR/$_id/raw.yaml.dl.$$"
    _hdr_tmp="$PROFILES_DIR/$_id/headers.dl.$$"
    rm -f "$_raw_tmp" "$_hdr_tmp"

    _dl_ok=0
    if http_download_sub "$_url" "$_raw_tmp" "$_hdr_tmp" 0; then
        _dl_ok=1
    elif is_mihomo_running && [ -x "$BUSYBOX" ]; then
        rm -f "$_raw_tmp" "$_hdr_tmp"
        if http_download_sub "$_url" "$_raw_tmp" "$_hdr_tmp" 1; then
            _dl_ok=1
        fi
    fi

    if [ "$_dl_ok" -ne 1 ]; then
        rm -f "$_raw_tmp" "$_hdr_tmp"
        emit_error "DOWNLOAD_FAILED" "订阅下载失败，请检查网络或订阅链接是否有效"
        exit 1
    fi

    _userinfo=$(run_awk -v cr="$(printf '\r')" '
        {
            line = $0
            sub(cr "$", "", line)
            gsub(/^[ \t]+/, "", line)
            low = tolower(line)
            if (index(low, "subscription-userinfo:") == 1) {
                val = substr(line, 23)
                gsub(/^[ \t]+|[ \t]+$/, "", val)
                last = val
            }
        }
        END { if (last != "") print last }
    ' "$_hdr_tmp" 2>/dev/null)
    rm -f "$_hdr_tmp"

    finalize_profile_raw "$_id" "$_raw_tmp" "$_userinfo"
}

cmd_install_raw() {
    ensure_dirs || { emit_error "INIT_FAILED" "无法初始化目录"; exit 1; }
    _id="${1:-}"
    _src_path="${2:-}"
    _userinfo_b64="${3:-}"
    if [ -z "$_id" ]; then
        _id=$(get_active_profile_id)
    fi
    if ! is_valid_profile_id "$_id" || [ ! -d "$PROFILES_DIR/$_id" ]; then
        emit_error "NO_PROFILE" "未找到对应的订阅目录"
        exit 1
    fi
    if [ -z "$_src_path" ] || [ ! -f "$_src_path" ] || [ ! -s "$_src_path" ]; then
        emit_error "INVALID_INPUT" "待导入的订阅文件不存在或为空"
        exit 1
    fi

    _raw_tmp="$PROFILES_DIR/$_id/raw.yaml.dl.$$"
    rm -f "$_raw_tmp"
    if ! cp -f "$_src_path" "$_raw_tmp" 2>/dev/null || [ ! -s "$_raw_tmp" ]; then
        rm -f "$_raw_tmp"
        emit_error "COPY_FAILED" "无法读取待导入的订阅文件"
        exit 1
    fi
    chmod 600 "$_raw_tmp" 2>/dev/null || :

    _userinfo=""
    if [ -n "$_userinfo_b64" ]; then
        _userinfo=$(printf '%s' "$_userinfo_b64" | run_base64_decode 2>/dev/null | tr -d '\r\n')
    fi

    finalize_profile_raw "$_id" "$_raw_tmp" "$_userinfo"
}

cmd_get_profile_url() {
    ensure_dirs >/dev/null 2>&1 || :
    _id="${1:-}"
    if [ -z "$_id" ]; then
        _id=$(get_active_profile_id)
    fi
    if ! is_valid_profile_id "$_id" || [ ! -d "$PROFILES_DIR/$_id" ]; then
        emit_error "NO_PROFILE" "未找到对应的订阅"
        exit 1
    fi
    _url=$(read_meta_field "$PROFILES_DIR/$_id/meta.env" "URL")
    printf '{"ok":true,"profileId":"%s","url":"%s"}\n' \
        "$(json_escape "$_id")" "$(json_escape "$_url")"
}

cmd_list_profiles() {
    ensure_dirs >/dev/null 2>&1 || :
    _active_id=$(get_active_profile_id)
    printf '{"ok":true,"activeProfileId":"%s","profiles":[' "$(json_escape "$_active_id")"
    _first=1
    if [ -d "$PROFILES_DIR" ]; then
        for _dir in "$PROFILES_DIR"/*; do
            [ -d "$_dir" ] || continue
            _id=$(basename -- "$_dir")
            is_valid_profile_id "$_id" || continue
            _meta="$_dir/meta.env"
            _name=$(read_meta_field "$_meta" "NAME")
            [ -n "$_name" ] || _name="$_id"
            _url=$(read_meta_field "$_meta" "URL")
            _has_url="false"
            [ -n "$_url" ] && _has_url="true"
            _updated=$(read_meta_field "$_meta" "UPDATED_AT" | tr -dc '0-9')
            [ -n "$_updated" ] || _updated=0
            _userinfo=$(read_meta_field "$_meta" "USERINFO")
            _sz=0
            if [ -f "$_dir/raw.yaml" ]; then
                _sz=$(wc -c <"$_dir/raw.yaml" 2>/dev/null | tr -dc '0-9')
                [ -n "$_sz" ] || _sz=0
            fi
            _is_active="false"
            [ "$_id" = "$_active_id" ] && _is_active="true"
            if [ "$_first" -eq 0 ]; then
                printf ','
            fi
            _first=0
            printf '{"id":"%s","name":"%s","hasUrl":%s,"updatedAt":%s,"userinfo":"%s","sizeBytes":%s,"active":%s}' \
                "$(json_escape "$_id")" \
                "$(json_escape "$_name")" \
                "$_has_url" \
                "$_updated" \
                "$(json_escape "$_userinfo")" \
                "$_sz" \
                "$_is_active"
        done
    fi
    printf ']}\n'
}

cmd_save_profile() {
    _id="${1:-}"
    _name_b64="${2:-}"
    _url_b64="${3:-}"
    _updated_arg="${4:-}"
    if ! is_valid_profile_id "$_id"; then
        emit_error "INVALID_ID" "订阅 ID 格式非法"
        exit 1
    fi
    ensure_dirs || { emit_error "INIT_FAILED" "无法初始化目录"; exit 1; }
    _name=$(printf '%s' "$_name_b64" | run_base64_decode 2>/dev/null | tr -d '\r\n')
    _url=$(printf '%s' "$_url_b64" | run_base64_decode 2>/dev/null | tr -d '\r\n')
    [ -n "$_name" ] || _name="$_id"

    _pdir="$PROFILES_DIR/$_id"
    mkdir -p "$_pdir" || { emit_error "MKDIR_FAILED" "无法创建订阅目录"; exit 1; }
    chmod 700 "$_pdir" 2>/dev/null || :

    _meta="$_pdir/meta.env"
    if [ -n "$_updated_arg" ]; then
        _prev_updated=$(printf '%s' "$_updated_arg" | tr -dc '0-9')
    else
        _prev_updated=$(read_meta_field "$_meta" "UPDATED_AT" | tr -dc '0-9')
    fi
    [ -n "$_prev_updated" ] || _prev_updated=0
    _prev_userinfo=$(read_meta_field "$_meta" "USERINFO")
    write_meta_file "$_meta" "$_name" "$_url" "$_prev_updated" "$_prev_userinfo"

    _has_url="false"
    [ -n "$_url" ] && _has_url="true"
    printf '{"ok":true,"id":"%s","name":"%s","hasUrl":%s}\n' \
        "$(json_escape "$_id")" "$(json_escape "$_name")" "$_has_url"
}

cmd_delete_profile() {
    _id="${1:-}"
    if ! is_valid_profile_id "$_id"; then
        emit_error "INVALID_ID" "订阅 ID 格式非法"
        exit 1
    fi
    ensure_dirs || { emit_error "INIT_FAILED" "无法初始化目录"; exit 1; }
    _active_id=$(get_active_profile_id)
    if [ "$_id" = "$_active_id" ] && is_mihomo_running; then
        emit_error "PROFILE_IN_USE" "无法删除正在运行中的订阅，请先切换其他订阅或关闭透明代理"
        exit 1
    fi
    rm -rf "$PROFILES_DIR/$_id"
    if [ "$_id" = "$_active_id" ]; then
        rm -f "$ACTIVE_PROFILE_FILE"
    fi
    printf '{"ok":true,"id":"%s"}\n' "$(json_escape "$_id")"
}

cmd_apply_bypass() {
    ensure_dirs || { emit_error "INIT_FAILED" "无法初始化目录"; exit 1; }
    if is_mihomo_running; then
        if ! "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" apply >/dev/null 2>&1; then
            emit_error "RULES_FAILED" "刷新分应用绕过规则失败"
            exit 1
        fi
    fi
    _bcount=$(count_bypass_packages)
    printf '{"ok":true,"bypassCount":%s}\n' "$_bcount"
}

cmd_get_bypass() {
    ensure_dirs >/dev/null 2>&1 || :
    printf '{"ok":true,"packages":['
    _first=1
    if [ -r "$BYPASS_FILE" ]; then
        while IFS= read -r _pkg || [ -n "$_pkg" ]; do
            _pkg=$(printf '%s' "$_pkg" | tr -d ' \t\r')
            case "$_pkg" in
                ""|\#*) continue ;;
            esac
            if [ "$_first" -eq 0 ]; then
                printf ','
            fi
            _first=0
            printf '"%s"' "$(json_escape "$_pkg")"
        done <"$BYPASS_FILE"
    fi
    printf ']}\n'
}

cmd_set_bypass() {
    _b64="${1:-}"
    ensure_dirs || { emit_error "INIT_FAILED" "无法初始化目录"; exit 1; }
    _tmp="$BYPASS_FILE.tmp.$$"
    if [ -n "$_b64" ]; then
        printf '%s' "$_b64" | run_base64_decode 2>/dev/null | run_awk -v cr="$(printf '\r')" '
            {
                s = $0
                sub(cr "$", "", s)
                gsub(/^[ \t]+|[ \t]+$/, "", s)
                if (s ~ /^[A-Za-z0-9._]+$/ && !seen[s]++) print s
            }
        ' >"$_tmp"
    else
        : >"$_tmp"
    fi
    mv -f "$_tmp" "$BYPASS_FILE"
    chmod 600 "$BYPASS_FILE" 2>/dev/null || :
    cmd_apply_bypass
}

SUBCMD="${1:-status}"
shift 2>/dev/null || :

case "$SUBCMD" in
    status)
        print_status_json
        ;;
    get-secret)
        ensure_secret
        printf '\n'
        ;;
    list-profiles)
        cmd_list_profiles
        ;;
    get-profile-url)
        cmd_get_profile_url "${1:-}"
        ;;
    get-bypass)
        cmd_get_bypass
        ;;
    start)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_start
        ;;
    stop)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_stop
        ;;
    toggle)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        if is_mihomo_running && "$SH_BIN" "$SCRIPT_DIR/tproxy_rules.sh" status >/dev/null 2>&1; then
            cmd_stop
        else
            cmd_start
        fi
        ;;
    set-mode)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_set_mode "${1:-}"
        ;;
    switch-profile)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_switch_profile "${1:-}"
        ;;
    refresh)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_refresh "${1:-}"
        ;;
    install-raw)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_install_raw "${1:-}" "${2:-}" "${3:-}"
        ;;
    save-profile)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_save_profile "${1:-}" "${2:-}" "${3:-}" "${4:-}"
        ;;
    delete-profile)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_delete_profile "${1:-}"
        ;;
    apply-bypass)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_apply_bypass
        ;;
    set-bypass)
        acquire_lock || { emit_error "LOCK_BUSY" "另一个代理操作正在进行，请稍候"; exit 1; }
        cmd_set_bypass "${1:-}"
        ;;
    *)
        emit_error "UNKNOWN_CMD" "未知子命令：$SUBCMD"
        exit 1
        ;;
esac
