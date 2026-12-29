#!/system/bin/sh
# Merge user subscription YAML with stealth KernelSU TPROXY runtime header
# Usage: config_merge.sh <raw_yaml> <output_yaml> <mode> <secret>

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/common.sh"

RAW_YAML="${1:-}"
OUT_YAML="${2:-}"
MODE_ARG="${3:-rule}"
SECRET_ARG="${4:-}"

if [ -z "$RAW_YAML" ] || [ -z "$OUT_YAML" ]; then
    echo "Usage: config_merge.sh <raw_yaml> <output_yaml> <mode> <secret>" >&2
    exit 1
fi

if [ ! -r "$RAW_YAML" ]; then
    echo "Input YAML not readable: $RAW_YAML" >&2
    exit 1
fi

case "$MODE_ARG" in
    rule|global|direct) MODE="$MODE_ARG" ;;
    *) MODE="rule" ;;
esac

if [ -z "$SECRET_ARG" ]; then
    echo "API secret is required" >&2
    exit 1
fi

OUT_DIR=$(dirname -- "$OUT_YAML")
mkdir -p "$OUT_DIR" || exit 1
TMP_OUT="${OUT_YAML}.tmp.$$"

# Escape single quotes in secret for YAML single-quoted scalar
SAFE_SECRET=$(printf '%s' "$SECRET_ARG" | tr -d "\r\n'")
BOM_STR=$(printf '\357\273\277')
CR_STR=$(printf '\r')

_old_umask=$(umask)
umask 077

run_awk \
    -v bom="$BOM_STR" \
    -v cr="$CR_STR" \
    -v sq="'" \
    -v mode="$MODE" \
    -v secret="$SAFE_SECRET" \
    -v tproxy_port="$TPROXY_PORT" \
    -v dns_port="$DNS_PORT" \
    -v api_port="$API_PORT" \
    -v bypass_mark_dec="$BYPASS_MARK_DEC" '
    function indent_of(s) {
        match(s, /^[ \t]*/)
        return RLENGTH
    }

    function trim(s) {
        gsub(/^[ \t]+|[ \t]+$/, "", s)
        return s
    }

    function strip_inline_comment(s,    i, n, ch, prev, in_sq, in_dq) {
        n = length(s)
        in_sq = 0
        in_dq = 0
        for (i = 1; i <= n; i++) {
            ch = substr(s, i, 1)
            if (in_sq) {
                if (ch == sq) {
                    if (substr(s, i + 1, 1) == sq) { i++ }
                    else { in_sq = 0 }
                }
            } else if (in_dq) {
                if (ch == "\\") { i++ }
                else if (ch == "\"") { in_dq = 0 }
            } else {
                if (ch == sq) { in_sq = 1 }
                else if (ch == "\"") { in_dq = 1 }
                else if (ch == "#") {
                    prev = (i > 1) ? substr(s, i - 1, 1) : " "
                    if (prev == " " || prev == "\t") {
                        return trim(substr(s, 1, i - 1))
                    }
                }
            }
        }
        return trim(s)
    }

    function unquote_scalar(s,    n, inner, out, i, ch) {
        s = trim(s)
        n = length(s)
        if (n >= 2 && substr(s, 1, 1) == sq && substr(s, n, 1) == sq) {
            inner = substr(s, 2, n - 2)
            gsub(sq sq, sq, inner)
            return inner
        }
        if (n >= 2 && substr(s, 1, 1) == "\"" && substr(s, n, 1) == "\"") {
            inner = substr(s, 2, n - 2)
            out = ""
            for (i = 1; i <= length(inner); i++) {
                ch = substr(inner, i, 1)
                if (ch == "\\" && i < length(inner)) {
                    i++
                    out = out substr(inner, i, 1)
                } else {
                    out = out ch
                }
            }
            return out
        }
        return s
    }

    function yaml_single_quote(s,    out) {
        out = s
        gsub(sq, sq sq, out)
        return sq out sq
    }

    function yaml_format_dns_scalar(s) {
        if (s ~ /^[A-Za-z0-9][A-Za-z0-9._\/:@=-]*$/) {
            return s
        }
        return yaml_single_quote(s)
    }

    # Parse YAML mapping line (already left-trimmed) into PK_OK, PK_KEY, PK_VAL (comment stripped)
    function parse_kv(s,    i, n, ch, after, q, k, v, cpos) {
        PK_OK = 0
        PK_KEY = ""
        PK_VAL = ""
        n = length(s)
        if (n == 0) return 0
        ch = substr(s, 1, 1)
        if (ch == sq) {
            i = 2
            while (i <= n) {
                if (substr(s, i, 1) == sq) {
                    if (substr(s, i + 1, 1) == sq) {
                        i += 2
                        continue
                    }
                    break
                }
                i++
            }
            if (i > n) return 0
            k = substr(s, 1, i)
            i++
            while (i <= n && (substr(s, i, 1) == " " || substr(s, i, 1) == "\t")) i++
            if (i > n || substr(s, i, 1) != ":") return 0
            after = substr(s, i + 1, 1)
            if (after != "" && after != " " && after != "\t") return 0
            PK_OK = 1
            PK_KEY = unquote_scalar(k)
            PK_VAL = strip_inline_comment(substr(s, i + 1))
            return 1
        }
        if (ch == "\"") {
            i = 2
            while (i <= n) {
                if (substr(s, i, 1) == "\\") {
                    i += 2
                    continue
                }
                if (substr(s, i, 1) == "\"") break
                i++
            }
            if (i > n) return 0
            k = substr(s, 1, i)
            i++
            while (i <= n && (substr(s, i, 1) == " " || substr(s, i, 1) == "\t")) i++
            if (i > n || substr(s, i, 1) != ":") return 0
            after = substr(s, i + 1, 1)
            if (after != "" && after != " " && after != "\t") return 0
            PK_OK = 1
            PK_KEY = unquote_scalar(k)
            PK_VAL = strip_inline_comment(substr(s, i + 1))
            return 1
        }
        cpos = 0
        for (i = 1; i <= n; i++) {
            if (substr(s, i, 1) == ":") {
                after = substr(s, i + 1, 1)
                if (after == "" || after == " " || after == "\t") {
                    cpos = i
                    break
                }
            }
        }
        if (cpos <= 1) return 0
        PK_OK = 1
        PK_KEY = trim(substr(s, 1, cpos - 1))
        PK_VAL = strip_inline_comment(substr(s, cpos + 1))
        return 1
    }

    function flow_bracket_balance(s,    i, n, ch, in_sq, in_dq, depth) {
        n = length(s)
        in_sq = 0
        in_dq = 0
        depth = 0
        for (i = 1; i <= n; i++) {
            ch = substr(s, i, 1)
            if (in_sq) {
                if (ch == sq) {
                    if (substr(s, i + 1, 1) == sq) { i++ }
                    else { in_sq = 0 }
                }
            } else if (in_dq) {
                if (ch == "\\") { i++ }
                else if (ch == "\"") { in_dq = 0 }
            } else {
                if (ch == sq) { in_sq = 1 }
                else if (ch == "\"") { in_dq = 1 }
                else if (ch == "[") { depth++ }
                else if (ch == "]") {
                    depth--
                    if (depth == 0) return 1
                }
            }
        }
        return 0
    }

    function flow_brace_balance(s,    i, n, ch, in_sq, in_dq, depth, started) {
        n = length(s)
        in_sq = 0
        in_dq = 0
        depth = 0
        started = 0
        for (i = 1; i <= n; i++) {
            ch = substr(s, i, 1)
            if (in_sq) {
                if (ch == sq) {
                    if (substr(s, i + 1, 1) == sq) { i++ }
                    else { in_sq = 0 }
                }
            } else if (in_dq) {
                if (ch == "\\") { i++ }
                else if (ch == "\"") { in_dq = 0 }
            } else {
                if (ch == sq) { in_sq = 1 }
                else if (ch == "\"") { in_dq = 1 }
                else if (ch == "{") {
                    depth++
                    started = 1
                } else if (ch == "}") {
                    depth--
                    if (started && depth == 0) return 1
                }
            }
        }
        return 0
    }

    function parse_flow_list(s, arr,    i, n, ch, in_sq, in_dq, depth, start_pos, end_pos, inner, cur, count, item) {
        delete arr
        s = trim(s)
        n = length(s)
        start_pos = 0
        end_pos = 0
        in_sq = 0
        in_dq = 0
        depth = 0
        for (i = 1; i <= n; i++) {
            ch = substr(s, i, 1)
            if (in_sq) {
                if (ch == sq) {
                    if (substr(s, i + 1, 1) == sq) { i++ }
                    else { in_sq = 0 }
                }
            } else if (in_dq) {
                if (ch == "\\") { i++ }
                else if (ch == "\"") { in_dq = 0 }
            } else {
                if (ch == sq) { in_sq = 1 }
                else if (ch == "\"") { in_dq = 1 }
                else if (ch == "[") {
                    if (depth == 0) start_pos = i
                    depth++
                } else if (ch == "]") {
                    depth--
                    if (depth == 0 && start_pos > 0) {
                        end_pos = i
                        break
                    }
                }
            }
        }
        if (start_pos == 0 || end_pos <= start_pos) return 0
        inner = substr(s, start_pos + 1, end_pos - start_pos - 1)
        n = length(inner)
        in_sq = 0
        in_dq = 0
        depth = 0
        cur = ""
        count = 0
        for (i = 1; i <= n; i++) {
            ch = substr(inner, i, 1)
            if (in_sq) {
                cur = cur ch
                if (ch == sq) {
                    if (substr(inner, i + 1, 1) == sq) {
                        i++
                        cur = cur sq
                    } else {
                        in_sq = 0
                    }
                }
            } else if (in_dq) {
                cur = cur ch
                if (ch == "\\" && i < n) {
                    i++
                    cur = cur substr(inner, i, 1)
                } else if (ch == "\"") {
                    in_dq = 0
                }
            } else {
                if (ch == sq) {
                    in_sq = 1
                    cur = cur ch
                } else if (ch == "\"") {
                    in_dq = 1
                    cur = cur ch
                } else if (ch == "[" || ch == "{") {
                    depth++
                    cur = cur ch
                } else if (ch == "]" || ch == "}") {
                    depth--
                    cur = cur ch
                } else if (ch == "," && depth == 0) {
                    item = unquote_scalar(cur)
                    if (item != "") {
                        count++
                        arr[count] = item
                    }
                    cur = ""
                } else {
                    cur = cur ch
                }
            }
        }
        item = unquote_scalar(cur)
        if (item != "") {
            count++
            arr[count] = item
        }
        return count
    }

    function add_skip_domain(val,    low) {
        val = trim(val)
        if (val == "") return
        low = tolower(val)
        if (!(low in skip_seen)) {
            skip_seen[low] = 1
            skip_count++
            skip_list[skip_count] = val
        }
    }

    function add_psn(val) {
        val = trim(val)
        if (val == "") return
        if (!(val in psn_seen)) {
            psn_seen[val] = 1
            psn_count++
            psn_list[psn_count] = val
        }
    }

    function ensure_nsp_key(k,    idx) {
        k = trim(k)
        if (k == "") return 0
        if (k in nsp_key_idx) {
            idx = nsp_key_idx[k]
            nsp_val_count[idx] = 0
            return idx
        }
        nsp_key_count++
        idx = nsp_key_count
        nsp_key_idx[k] = idx
        nsp_keys[idx] = k
        nsp_val_count[idx] = 0
        return idx
    }

    function add_nsp_val(idx, v,    c) {
        if (idx <= 0) return
        v = trim(v)
        if (v == "") return
        c = nsp_val_count[idx] + 1
        nsp_val_count[idx] = c
        nsp_vals[idx, c] = v
    }

    function is_exempt_name(val,    low) {
        if (index(val, "保活") > 0) return 1
        low = tolower(val)
        if (index(low, "keepalive") > 0) return 1
        return 0
    }

    function is_flow_pg_exempt(raw_text,    s, i, n, ch, pos, depth, at_key, rem, klen, vpos, vstart, val, in_sq, in_dq, inner_start, inner_end) {
        s = raw_text
        n = length(s)
        inner_start = 0
        inner_end = 0
        in_sq = 0
        in_dq = 0
        depth = 0
        for (i = 1; i <= n; i++) {
            ch = substr(s, i, 1)
            if (in_sq) {
                if (ch == sq) {
                    if (substr(s, i + 1, 1) == sq) { i++ }
                    else { in_sq = 0 }
                }
            } else if (in_dq) {
                if (ch == "\\") { i++ }
                else if (ch == "\"") { in_dq = 0 }
            } else {
                if (ch == sq) { in_sq = 1 }
                else if (ch == "\"") { in_dq = 1 }
                else if (ch == "{") {
                    if (depth == 0) inner_start = i
                    depth++
                } else if (ch == "}") {
                    depth--
                    if (depth == 0 && inner_start > 0) {
                        inner_end = i
                        break
                    }
                }
            }
        }
        if (inner_start == 0 || inner_end <= inner_start) return 0
        s = substr(s, inner_start + 1, inner_end - inner_start - 1)
        n = length(s)
        pos = 1
        depth = 0
        at_key = 1
        while (pos <= n) {
            ch = substr(s, pos, 1)
            if (ch == " " || ch == "\t" || ch == "\n") {
                pos++
                continue
            }
            if (at_key && depth == 0) {
                # Read key (quoted or bare)
                rem = substr(s, pos)
                klen = 0
                if (ch == sq) {
                    i = pos + 1
                    while (i <= n) {
                        if (substr(s, i, 1) == sq) {
                            if (substr(s, i + 1, 1) == sq) { i += 2; continue }
                            break
                        }
                        i++
                    }
                    kname = unquote_scalar(substr(s, pos, i - pos + 1))
                    pos = i + 1
                } else if (ch == "\"") {
                    i = pos + 1
                    while (i <= n) {
                        if (substr(s, i, 1) == "\\") { i += 2; continue }
                        if (substr(s, i, 1) == "\"") break
                        i++
                    }
                    kname = unquote_scalar(substr(s, pos, i - pos + 1))
                    pos = i + 1
                } else {
                    i = pos
                    while (i <= n && substr(s, i, 1) != ":" && substr(s, i, 1) != "," && substr(s, i, 1) != "}") i++
                    kname = trim(substr(s, pos, i - pos))
                    pos = i
                }
                while (pos <= n && (substr(s, pos, 1) == " " || substr(s, pos, 1) == "\t")) pos++
                if (pos <= n && substr(s, pos, 1) == ":") {
                    pos++
                    while (pos <= n && (substr(s, pos, 1) == " " || substr(s, pos, 1) == "\t")) pos++
                    if (kname == "name" || kname == "hidden") {
                        ch = substr(s, pos, 1)
                        if (ch == sq) {
                            i = pos + 1
                            while (i <= n) {
                                if (substr(s, i, 1) == sq) {
                                    if (substr(s, i + 1, 1) == sq) { i += 2; continue }
                                    break
                                }
                                i++
                            }
                            val = unquote_scalar(substr(s, pos, i - pos + 1))
                            pos = i + 1
                        } else if (ch == "\"") {
                            i = pos + 1
                            while (i <= n) {
                                if (substr(s, i, 1) == "\\") { i += 2; continue }
                                if (substr(s, i, 1) == "\"") break
                                i++
                            }
                            val = unquote_scalar(substr(s, pos, i - pos + 1))
                            pos = i + 1
                        } else {
                            i = pos
                            while (i <= n && substr(s, i, 1) != "," && substr(s, i, 1) != "}") i++
                            val = trim(substr(s, pos, i - pos))
                            pos = i
                        }
                        if (kname == "name" && is_exempt_name(val)) return 1
                        if (kname == "hidden" && tolower(val) == "true") return 1
                        at_key = 0
                        continue
                    }
                    at_key = 0
                    continue
                }
                at_key = 0
                continue
            }

            if (ch == sq) {
                pos++
                while (pos <= n) {
                    if (substr(s, pos, 1) == sq) {
                        if (substr(s, pos + 1, 1) == sq) { pos += 2; continue }
                        pos++
                        break
                    }
                    pos++
                }
                continue
            }
            if (ch == "\"") {
                pos++
                while (pos <= n) {
                    if (substr(s, pos, 1) == "\\") { pos += 2; continue }
                    if (substr(s, pos, 1) == "\"") { pos++; break }
                    pos++
                }
                continue
            }
            if (ch == "{" || ch == "[") {
                depth++
            } else if (ch == "}" || ch == "]") {
                if (depth > 0) depth--
            } else if (ch == "," && depth == 0) {
                at_key = 1
            }
            pos++
        }
        return 0
    }

    function is_pg_buf_exempt(    i, l, trimmed, ind, prop_ind, flow_joined, first_after_dash, v) {
        if (pg_buf_n <= 0) return 0
        if (pg_is_flow) {
            flow_joined = ""
            for (i = 1; i <= pg_buf_n; i++) {
                flow_joined = flow_joined " " strip_inline_comment(pg_buf[i])
            }
            return is_flow_pg_exempt(flow_joined)
        }

        prop_ind = -1
        for (i = 1; i <= pg_buf_n; i++) {
            l = pg_buf[i]
            trimmed = trim(l)
            if (trimmed == "" || substr(trimmed, 1, 1) == "#") continue
            if (i == 1) {
                if (match(l, /^[ \t]*-[ \t]+/)) {
                    prop_ind = RLENGTH
                    first_after_dash = substr(l, RLENGTH + 1)
                    if (parse_kv(first_after_dash)) {
                        v = unquote_scalar(PK_VAL)
                        if (PK_KEY == "name" && is_exempt_name(v)) return 1
                        if (PK_KEY == "hidden" && tolower(v) == "true") return 1
                    }
                }
                continue
            }
            ind = indent_of(l)
            if (prop_ind < 0) prop_ind = ind
            if (ind != prop_ind) continue
            if (substr(trimmed, 1, 1) == "-") continue
            if (parse_kv(trimmed)) {
                v = unquote_scalar(PK_VAL)
                if (PK_KEY == "name" && is_exempt_name(v)) return 1
                if (PK_KEY == "hidden" && tolower(v) == "true") return 1
            }
        }
        return 0
    }

    function flush_pg_buf(    i, exempt) {
        if (pg_buf_n <= 0) return
        exempt = is_pg_buf_exempt()
        for (i = 1; i <= pg_buf_n; i++) {
            if (exempt) {
                print pg_buf[i]
            } else {
                print rewrite_power_line(pg_buf[i])
            }
        }
        pg_buf_n = 0
        pg_item_indent = -1
        pg_is_flow = 0
        pg_flow_acc = ""
    }

    function rewrite_power_line(line,    i, n, ch, prev, in_sq, in_dq, code, comment, out, pos, rem, at_key, full_len, pfx_len, val_len, tail, num_str, num_val, after_ch) {
        n = length(line)
        in_sq = 0
        in_dq = 0
        code = line
        comment = ""
        for (i = 1; i <= n; i++) {
            ch = substr(line, i, 1)
            if (in_sq) {
                if (ch == sq) {
                    if (substr(line, i + 1, 1) == sq) { i++ }
                    else { in_sq = 0 }
                }
            } else if (in_dq) {
                if (ch == "\\") { i++ }
                else if (ch == "\"") { in_dq = 0 }
            } else {
                if (ch == sq) { in_sq = 1 }
                else if (ch == "\"") { in_dq = 1 }
                else if (ch == "#") {
                    prev = (i > 1) ? substr(line, i - 1, 1) : " "
                    if (prev == " " || prev == "\t") {
                        code = substr(line, 1, i - 1)
                        comment = substr(line, i)
                        break
                    }
                }
            }
        }

        out = ""
        pos = 1
        n = length(code)
        at_key = 1
        while (pos <= n) {
            ch = substr(code, pos, 1)
            if (ch == sq) {
                out = out ch
                pos++
                while (pos <= n) {
                    ch = substr(code, pos, 1)
                    out = out ch
                    pos++
                    if (ch == sq) {
                        if (pos <= n && substr(code, pos, 1) == sq) {
                            out = out sq
                            pos++
                        } else {
                            break
                        }
                    }
                }
                at_key = 0
                continue
            }
            if (ch == "\"") {
                out = out ch
                pos++
                while (pos <= n) {
                    ch = substr(code, pos, 1)
                    out = out ch
                    pos++
                    if (ch == "\\" && pos <= n) {
                        out = out substr(code, pos, 1)
                        pos++
                    } else if (ch == "\"") {
                        break
                    }
                }
                at_key = 0
                continue
            }

            if (at_key) {
                rem = substr(code, pos)
                if (match(rem, /^lazy[ \t]*:[ \t]*[Ff][Aa][Ll][Ss][Ee]/)) {
                    full_len = RLENGTH
                    tail = substr(rem, full_len + 1)
                    if (tail ~ /^[ \t]*$/ || tail ~ /^[ \t]*[,}]/) {
                        match(rem, /^lazy[ \t]*:[ \t]*/)
                        pfx_len = RLENGTH
                        out = out substr(rem, 1, pfx_len) "true"
                        pos += full_len
                        at_key = 0
                        continue
                    }
                }
                if (match(rem, /^interval[ \t]*:[ \t]*[0-9]+/)) {
                    full_len = RLENGTH
                    tail = substr(rem, full_len + 1)
                    if (tail ~ /^[ \t]*$/ || tail ~ /^[ \t]*[,}]/) {
                        match(rem, /^interval[ \t]*:[ \t]*/)
                        pfx_len = RLENGTH
                        val_len = full_len - pfx_len
                        num_str = substr(rem, pfx_len + 1, val_len)
                        num_val = num_str + 0
                        if (num_val > 0 && num_val < 600) {
                            out = out substr(rem, 1, pfx_len) "600"
                        } else {
                            out = out substr(rem, 1, full_len)
                        }
                        pos += full_len
                        at_key = 0
                        continue
                    }
                }
            }

            out = out ch
            if (ch == " " || ch == "\t") {
                # keep at_key unchanged
            } else if (ch == "{" || ch == ",") {
                at_key = 1
            } else if (ch == "-" && at_key) {
                after_ch = (pos < n) ? substr(code, pos + 1, 1) : ""
                if (after_ch == " " || after_ch == "\t") {
                    at_key = 1
                } else {
                    at_key = 0
                }
            } else {
                at_key = 0
            }
            pos++
        }
        return out comment
    }

    function emit_header(    i, j, k, has_cn_policy) {
        if (header_emitted) return
        header_emitted = 1

        # Append built-in fallback skip-domain entries (deduplicated, preserving subscription order first)
        add_skip_domain("Mijia Cloud")
        add_skip_domain("+.push.apple.com")
        add_skip_domain("+.lan")
        add_skip_domain("+.local")
        add_skip_domain("+.weixin.qq.com")
        add_skip_domain("+.wechat.com")
        add_skip_domain("+.weixin.com")
        add_skip_domain("+.servicewechat.com")
        add_skip_domain("+.wechatos.net")
        add_skip_domain("+.wechatpay.cn")
        add_skip_domain("+.weixinbridge.com")
        add_skip_domain("+.weixinsxy.com")
        add_skip_domain("+.qq.com")
        add_skip_domain("+.qq.com.cn")
        add_skip_domain("+.ftn5k.com")
        add_skip_domain("+.tenpay.com")
        add_skip_domain("+.tencent-cloud.net")

        print "# Auto-generated by mihomo_tproxy_ksu - DO NOT EDIT MANUALLY"
        print "mixed-port: 0"
        print "port: 0"
        print "socks-port: 0"
        print "tproxy-port: " tproxy_port
        print "allow-lan: true"
        print "bind-address: " sq "*" sq
        print "mode: " mode
        print "ipv6: " ipv6_val
        print "log-level: warning"
        print "routing-mark: " bypass_mark_dec
        print "external-controller: " sq "127.0.0.1:" api_port sq
        print "secret: " sq secret sq
        print "find-process-mode: strict"
        print "unified-delay: true"
        print "tcp-concurrent: false"
        print "keep-alive-idle: 600"
        print "keep-alive-interval: 60"
        print "profile:"
        print "  store-selected: true"
        print "  store-fake-ip: false"
        print "tun:"
        print "  enable: false"
        print "sniffer:"
        print "  enable: true"
        print "  force-dns-mapping: true"
        print "  parse-pure-ip: true"
        print "  override-destination: false"
        print "  sniff:"
        print "    HTTP:"
        print "      ports: [80, 8080-8880]"
        print "      override-destination: false"
        print "    TLS:"
        print "      ports: [443, 8443]"
        print "      override-destination: true"
        print "    QUIC:"
        print "      ports: [443, 8443]"
        print "      override-destination: false"
        print "  skip-domain:"
        for (i = 1; i <= skip_count; i++) {
            print "    - " yaml_single_quote(skip_list[i])
        }
        print "dns:"
        print "  enable: true"
        print "  listen: " sq "[::]:" dns_port sq
        print "  ipv6: " ipv6_val
        print "  enhanced-mode: redir-host"
        print "  default-nameserver:"
        print "    - 1.1.1.1"
        print "    - 8.8.8.8"
        print "    - 223.5.5.5"
        if (psn_count > 0) {
            print "  proxy-server-nameserver:"
            for (i = 1; i <= psn_count; i++) {
                print "    - " yaml_format_dns_scalar(psn_list[i])
            }
        }
        print "  nameserver:"
        print "    - 1.1.1.1"
        print "    - 223.5.5.5"
        print "    - https://cloudflare-dns.com/dns-query"
        print "    - https://dns.alidns.com/dns-query"
        print "  nameserver-policy:"
        has_cn_policy = 0
        for (i = 1; i <= nsp_key_count; i++) {
            if (nsp_val_count[i] <= 0) continue
            k = nsp_keys[i]
            if (k == "geosite:cn,private") has_cn_policy = 1
            print "    " yaml_single_quote(k) ":"
            for (j = 1; j <= nsp_val_count[i]; j++) {
                print "      - " yaml_format_dns_scalar(nsp_vals[i, j])
            }
        }
        if (!has_cn_policy) {
            print "    " sq "geosite:cn,private" sq ":"
            print "      - 223.5.5.5"
            print "      - 119.29.29.29"
            print "      - https://dns.alidns.com/dns-query"
            print "      - https://doh.pub/dns-query"
        }
        print "  fallback:"
        print "    - https://dns.google/dns-query"
        print "  fallback-filter:"
        print "    geoip: true"
        print "    geoip-code: CN"
        print ""
    }

    BEGIN {
        strip["port"] = 1
        strip["socks-port"] = 1
        strip["redir-port"] = 1
        strip["tproxy-port"] = 1
        strip["mixed-port"] = 1
        strip["allow-lan"] = 1
        strip["bind-address"] = 1
        strip["external-controller"] = 1
        strip["external-controller-unix"] = 1
        strip["external-controller-tls"] = 1
        strip["secret"] = 1
        strip["routing-mark"] = 1
        strip["tun"] = 1
        strip["sniffer"] = 1
        strip["dns"] = 1
        strip["mode"] = 1
        strip["ipv6"] = 1
        strip["log-level"] = 1
        strip["find-process-mode"] = 1
        strip["unified-delay"] = 1
        strip["tcp-concurrent"] = 1
        strip["keep-alive-idle"] = 1
        strip["keep-alive-interval"] = 1
        strip["profile"] = 1

        pass = 0
        header_emitted = 0
        ipv6_val = "false"

        skip_count = 0
        psn_count = 0
        nsp_key_count = 0

        # Pass 1 state
        p1_section = ""
        in_skip_domain = 0
        skip_indent = -1
        in_skip_flow = 0
        skip_flow_acc = ""

        in_psn = 0
        psn_indent = -1
        in_psn_flow = 0
        psn_flow_acc = ""

        in_nsp = 0
        nsp_indent = -1
        cur_nsp_idx = 0
        in_nsp_flow = 0
        nsp_flow_acc = ""

        # Pass 2 state
        skip = 0
        section = ""
        pg_buf_n = 0
        pg_item_indent = -1
        pg_is_flow = 0
        pg_flow_acc = ""
    }

    FNR == 1 {
        pass++
        if (pass == 2) {
            emit_header()
        }
    }

    {
        line = $0
        if (FNR == 1 && index(line, bom) == 1) {
            line = substr(line, length(bom) + 1)
        }
        sub(cr "$", "", line)
    }

    pass == 1 {
        if (line ~ /^---([ \t]*|#.*)$/ || line ~ /^\.\.\.([ \t]*|#.*)$/) {
            p1_section = ""
            in_skip_domain = 0; in_skip_flow = 0
            in_psn = 0; in_psn_flow = 0
            in_nsp = 0; in_nsp_flow = 0; cur_nsp_idx = 0
            next
        }

        trimmed = trim(line)
        if (trimmed == "" || substr(trimmed, 1, 1) == "#") next

        ind = indent_of(line)

        # Handle ongoing multi-line flow lists before indentation resets
        if (in_skip_flow) {
            skip_flow_acc = skip_flow_acc " " strip_inline_comment(line)
            if (flow_bracket_balance(skip_flow_acc)) {
                cnt = parse_flow_list(skip_flow_acc, tmp_arr)
                for (fi = 1; fi <= cnt; fi++) add_skip_domain(tmp_arr[fi])
                in_skip_flow = 0
                in_skip_domain = 0
                skip_flow_acc = ""
            }
            next
        }
        if (in_psn_flow) {
            psn_flow_acc = psn_flow_acc " " strip_inline_comment(line)
            if (flow_bracket_balance(psn_flow_acc)) {
                cnt = parse_flow_list(psn_flow_acc, tmp_arr)
                for (fi = 1; fi <= cnt; fi++) add_psn(tmp_arr[fi])
                in_psn_flow = 0
                in_psn = 0
                psn_flow_acc = ""
            }
            next
        }
        if (in_nsp_flow) {
            nsp_flow_acc = nsp_flow_acc " " strip_inline_comment(line)
            if (flow_bracket_balance(nsp_flow_acc)) {
                cnt = parse_flow_list(nsp_flow_acc, tmp_arr)
                for (fi = 1; fi <= cnt; fi++) add_nsp_val(cur_nsp_idx, tmp_arr[fi])
                in_nsp_flow = 0
                nsp_flow_acc = ""
            }
            next
        }

        # Top-level key detection
        if (ind == 0 && line !~ /^-[ \t{[]/ && line != "-") {
            in_skip_domain = 0
            in_psn = 0
            in_nsp = 0
            cur_nsp_idx = 0
            if (parse_kv(trimmed)) {
                p1_section = PK_KEY
                if (PK_KEY == "ipv6") {
                    v = tolower(unquote_scalar(PK_VAL))
                    if (v == "true") {
                        ipv6_val = "true"
                    } else {
                        ipv6_val = "false"
                    }
                }
            } else {
                p1_section = ""
            }
            next
        }

        if (p1_section == "sniffer") {
            if (in_skip_domain) {
                if ((ind > skip_indent || (ind == skip_indent && trimmed ~ /^-[ \t]/)) && trimmed ~ /^-[ \t]/) {
                    val = strip_inline_comment(substr(trimmed, 2))
                    add_skip_domain(unquote_scalar(val))
                    next
                }
                if (ind <= skip_indent) {
                    in_skip_domain = 0
                } else {
                    in_skip_domain = 0
                }
            }
            if (parse_kv(trimmed) && PK_KEY == "skip-domain") {
                if (PK_VAL == "") {
                    in_skip_domain = 1
                    skip_indent = ind
                } else if (substr(PK_VAL, 1, 1) == "[") {
                    if (flow_bracket_balance(PK_VAL)) {
                        cnt = parse_flow_list(PK_VAL, tmp_arr)
                        for (fi = 1; fi <= cnt; fi++) add_skip_domain(tmp_arr[fi])
                    } else {
                        in_skip_flow = 1
                        skip_flow_acc = PK_VAL
                    }
                } else {
                    add_skip_domain(unquote_scalar(PK_VAL))
                }
            }
            next
        }

        if (p1_section == "dns") {
            if (in_psn) {
                if ((ind > psn_indent || (ind == psn_indent && trimmed ~ /^-[ \t]/)) && trimmed ~ /^-[ \t]/) {
                    val = strip_inline_comment(substr(trimmed, 2))
                    add_psn(unquote_scalar(val))
                    next
                }
                in_psn = 0
            }
            if (in_nsp) {
                if (ind <= nsp_indent) {
                    in_nsp = 0
                    cur_nsp_idx = 0
                } else {
                    if (trimmed ~ /^-[ \t]/) {
                        val = strip_inline_comment(substr(trimmed, 2))
                        add_nsp_val(cur_nsp_idx, unquote_scalar(val))
                    } else if (parse_kv(trimmed)) {
                        cur_nsp_idx = ensure_nsp_key(PK_KEY)
                        if (PK_VAL != "") {
                            if (substr(PK_VAL, 1, 1) == "[") {
                                if (flow_bracket_balance(PK_VAL)) {
                                    cnt = parse_flow_list(PK_VAL, tmp_arr)
                                    for (fi = 1; fi <= cnt; fi++) add_nsp_val(cur_nsp_idx, tmp_arr[fi])
                                } else {
                                    in_nsp_flow = 1
                                    nsp_flow_acc = PK_VAL
                                }
                            } else {
                                add_nsp_val(cur_nsp_idx, unquote_scalar(PK_VAL))
                            }
                        }
                    }
                    next
                }
            }

            if (parse_kv(trimmed)) {
                if (PK_KEY == "proxy-server-nameserver") {
                    if (PK_VAL == "") {
                        in_psn = 1
                        psn_indent = ind
                    } else if (substr(PK_VAL, 1, 1) == "[") {
                        if (flow_bracket_balance(PK_VAL)) {
                            cnt = parse_flow_list(PK_VAL, tmp_arr)
                            for (fi = 1; fi <= cnt; fi++) add_psn(tmp_arr[fi])
                        } else {
                            in_psn_flow = 1
                            psn_flow_acc = PK_VAL
                        }
                    } else {
                        add_psn(unquote_scalar(PK_VAL))
                    }
                } else if (PK_KEY == "nameserver-policy") {
                    if (PK_VAL == "") {
                        in_nsp = 1
                        nsp_indent = ind
                        cur_nsp_idx = 0
                    }
                }
            }
            next
        }
        next
    }

    # Pass 2: stream user body with stripped keys & power rewrites (exempting keepalive/hidden proxy-groups)
    pass == 2 {
        if (line ~ /^---([ \t]*|#.*)$/ || line ~ /^\.\.\.([ \t]*|#.*)$/) {
            flush_pg_buf()
            next
        }

        if (skip) {
            if (line ~ /^[ \t]*$/ || line ~ /^[ \t]+/ || line ~ /^#/ || line ~ /^-[ \t]/ || line == "-") {
                next
            }
            skip = 0
        }

        # Check if column-0 line begins a top-level YAML mapping key (not a sequence item)
        if (line !~ /^[ \t]/ && line !~ /^#/ && line !~ /^-[ \t{[]/ && line != "-") {
            cand = line
            colon = index(cand, ":")
            if (colon > 1) {
                key = substr(cand, 1, colon - 1)
                gsub(/^[ \t]+|[ \t]+$/, "", key)
                if ((substr(key, 1, 1) == "\"" && substr(key, length(key), 1) == "\"") ||
                    (substr(key, 1, 1) == sq && substr(key, length(key), 1) == sq)) {
                    key = substr(key, 2, length(key) - 2)
                }
                if (section == "proxy-groups") {
                    flush_pg_buf()
                }
                if (key in strip) {
                    skip = 1
                    section = ""
                    next
                }
                section = key
                print line
                next
            }
        }

        if (section == "proxy-groups") {
            trimmed = trim(line)
            ind = indent_of(line)

            if (pg_buf_n > 0 && pg_is_flow) {
                pg_buf_n++
                pg_buf[pg_buf_n] = line
                pg_flow_acc = pg_flow_acc " " strip_inline_comment(line)
                if (flow_brace_balance(pg_flow_acc)) {
                    flush_pg_buf()
                }
                next
            }

            if (trimmed == "" || substr(trimmed, 1, 1) == "#") {
                if (pg_buf_n > 0) {
                    pg_buf_n++
                    pg_buf[pg_buf_n] = line
                } else {
                    print line
                }
                next
            }

            is_seq_start = (trimmed ~ /^-[ \t]/ || trimmed == "-")
            if (pg_buf_n == 0) {
                if (is_seq_start) {
                    pg_buf_n = 1
                    pg_buf[1] = line
                    pg_item_indent = ind
                    after_dash = trim(substr(trimmed, 2))
                    if (substr(after_dash, 1, 1) == "{") {
                        pg_is_flow = 1
                        pg_flow_acc = strip_inline_comment(after_dash)
                        if (flow_brace_balance(pg_flow_acc)) {
                            flush_pg_buf()
                        }
                    } else {
                        pg_is_flow = 0
                    }
                    next
                }
                print rewrite_power_line(line)
                next
            }

            # Already inside a block proxy-group item
            if (is_seq_start && ind <= pg_item_indent) {
                flush_pg_buf()
                pg_buf_n = 1
                pg_buf[1] = line
                pg_item_indent = ind
                after_dash = trim(substr(trimmed, 2))
                if (substr(after_dash, 1, 1) == "{") {
                    pg_is_flow = 1
                    pg_flow_acc = strip_inline_comment(after_dash)
                    if (flow_brace_balance(pg_flow_acc)) {
                        flush_pg_buf()
                    }
                } else {
                    pg_is_flow = 0
                }
                next
            }

            pg_buf_n++
            pg_buf[pg_buf_n] = line
            next
        }

        if (section == "proxy-providers") {
            line = rewrite_power_line(line)
        }

        print line
    }

    END {
        if (!header_emitted) {
            emit_header()
        }
        flush_pg_buf()
    }
' "$RAW_YAML" "$RAW_YAML" >"$TMP_OUT"
RC=$?
umask "$_old_umask"

if [ "$RC" -ne 0 ]; then
    rm -f "$TMP_OUT"
    exit "$RC"
fi

mv -f "$TMP_OUT" "$OUT_YAML" || { rm -f "$TMP_OUT"; exit 1; }
chmod 600 "$OUT_YAML" 2>/dev/null || :
exit 0
