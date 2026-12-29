package com.chihayasoyo.tproxy

import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Locale

data class ProxyNode(
    val name: String,
    val type: String,
    val delayMs: Int?,
)

data class ProxyGroup(
    val name: String,
    val type: String,
    val now: String,
    val all: List<String>,
    val selectable: Boolean,
)

data class SubscriptionUserInfo(
    val upload: Long,
    val download: Long,
    val total: Long,
    val expireEpochSec: Long,
) {
    val used: Long
        get() = (upload.coerceAtLeast(0L) + download.coerceAtLeast(0L))

    val remaining: Long
        get() = (total - used).coerceAtLeast(0L)
}

data class TProxyStatus(
    val ok: Boolean,
    val running: Boolean,
    val pid: Int,
    val rulesActive: Boolean,
    val tunPresent: Boolean,
    val apiPort: Int,
    val mode: String,
    val activeProfileId: String,
    val activeProfileName: String,
    val coreVersion: String,
    val bypassCount: Int,
    val error: String = "",
    val message: String = "",
) {
    val isEffectivelyActive: Boolean
        get() = ok && running && rulesActive

    companion object {
        fun failure(error: String, message: String) = TProxyStatus(
            ok = false,
            running = false,
            pid = 0,
            rulesActive = false,
            tunPresent = false,
            apiPort = 19097,
            mode = "rule",
            activeProfileId = "",
            activeProfileName = "",
            coreVersion = "unknown",
            bypassCount = 0,
            error = error,
            message = message,
        )
    }
}

data class ProfileItem(
    val id: String,
    val name: String,
    val hasUrl: Boolean,
    val updatedAt: Long,
    val userinfo: String,
    val sizeBytes: Long,
    val active: Boolean,
)

data class RefreshResult(
    val ok: Boolean,
    val profileId: String,
    val updatedAt: Long,
    val userinfo: String,
    val error: String = "",
    val message: String = "",
)

object MihomoApiCodec {

    private val DISPLAYABLE_GROUP_TYPES = setOf("selector", "urltest", "fallback")
    private val HEX_CHARS = "0123456789ABCDEF".toCharArray()

    /**
     * RFC 3986 percent-encoding for URL path segments (UTF-8).
     * Encodes space as `%20` (never `+`), which is required by Mihomo REST API
     * when group or node names contain spaces, CJK characters, or emojis.
     */
    fun encodePathSegment(raw: String): String {
        val bytes = raw.toByteArray(StandardCharsets.UTF_8)
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            if (isUnreserved(v)) {
                sb.append(v.toChar())
            } else {
                sb.append('%')
                sb.append(HEX_CHARS[(v ushr 4) and 0x0F])
                sb.append(HEX_CHARS[v and 0x0F])
            }
        }
        return sb.toString()
    }

    private fun isUnreserved(ch: Int): Boolean {
        return (ch in 'A'.code..'Z'.code) ||
            (ch in 'a'.code..'z'.code) ||
            (ch in '0'.code..'9'.code) ||
            ch == '-'.code ||
            ch == '_'.code ||
            ch == '.'.code ||
            ch == '~'.code
    }

    fun parseProxiesResponse(json: String): Pair<List<ProxyGroup>, Map<String, ProxyNode>> {
        val root = JSONObject(json)
        val proxiesObj = root.optJSONObject("proxies") ?: return Pair(emptyList(), emptyMap())

        val nodes = LinkedHashMap<String, ProxyNode>()
        val rawGroups = LinkedHashMap<String, ProxyGroup>()
        val globalOrder = ArrayList<String>()

        val globalObj = proxiesObj.optJSONObject("GLOBAL")
        if (globalObj != null) {
            val allArr = globalObj.optJSONArray("all")
            if (allArr != null) {
                for (i in 0 until allArr.length()) {
                    val item = allArr.optString(i, "")
                    if (item.isNotEmpty()) globalOrder.add(item)
                }
            }
        }

        val keys = proxiesObj.keys()
        while (keys.hasNext()) {
            val name = keys.next()
            val item = proxiesObj.optJSONObject(name) ?: continue
            val type = item.optString("type", "")
            val delay = extractLatestDelay(item.optJSONArray("history"))
            nodes[name] = ProxyNode(name = name, type = type, delayMs = delay)

            val allArr = item.optJSONArray("all")
            if (allArr != null && allArr.length() > 0 && type.lowercase(Locale.ROOT) in DISPLAYABLE_GROUP_TYPES) {
                val members = ArrayList<String>(allArr.length())
                for (i in 0 until allArr.length()) {
                    val member = allArr.optString(i, "")
                    if (member.isNotEmpty()) members.add(member)
                }
                rawGroups[name] = ProxyGroup(
                    name = name,
                    type = type,
                    now = item.optString("now", ""),
                    all = members,
                    selectable = type.equals("Selector", ignoreCase = true),
                )
            }
        }

        val orderedGroups = ArrayList<ProxyGroup>(rawGroups.size)
        val placed = HashSet<String>()
        for (orderedName in globalOrder) {
            if (orderedName == "GLOBAL") continue
            val group = rawGroups[orderedName]
            if (group != null && placed.add(orderedName)) {
                orderedGroups.add(group)
            }
        }
        val remaining = rawGroups.keys
            .filter { it != "GLOBAL" && it !in placed }
            .sorted()
        for (name in remaining) {
            rawGroups[name]?.let {
                orderedGroups.add(it)
                placed.add(name)
            }
        }
        rawGroups["GLOBAL"]?.let { orderedGroups.add(it) }

        return Pair(orderedGroups, nodes)
    }

    private fun extractLatestDelay(history: JSONArray?): Int? {
        if (history == null || history.length() == 0) return null
        for (i in history.length() - 1 downTo 0) {
            val entry = history.optJSONObject(i) ?: continue
            val delay = entry.optInt("delay", 0)
            if (delay > 0) return delay
        }
        return null
    }

    fun parseDelayMap(json: String): Map<String, Int> {
        if (json.isBlank()) return emptyMap()
        val obj = JSONObject(json)
        val result = LinkedHashMap<String, Int>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            val value = obj.optInt(key, -1)
            if (value > 0) {
                result[key] = value
            }
        }
        return result
    }

    fun parseSingleDelay(json: String): Int? {
        if (json.isBlank()) return null
        val obj = JSONObject(json)
        val delay = obj.optInt("delay", -1)
        return if (delay > 0) delay else null
    }

    fun parseSubscriptionUserInfo(header: String?): SubscriptionUserInfo? {
        if (header.isNullOrBlank()) return null
        var upload = 0L
        var download = 0L
        var total = 0L
        var expire = 0L
        var matchedAny = false

        val parts = header.split(';', ',')
        for (part in parts) {
            val trimmed = part.trim()
            if (trimmed.isEmpty()) continue
            val eq = trimmed.indexOf('=')
            if (eq <= 0) continue
            val key = trimmed.substring(0, eq).trim().lowercase(Locale.ROOT)
            val rawVal = trimmed.substring(eq + 1).trim()
            val parsed = rawVal.toDoubleOrNull()?.toLong() ?: continue
            when (key) {
                "upload" -> {
                    upload = parsed.coerceAtLeast(0L)
                    matchedAny = true
                }
                "download" -> {
                    download = parsed.coerceAtLeast(0L)
                    matchedAny = true
                }
                "total" -> {
                    total = parsed.coerceAtLeast(0L)
                    matchedAny = true
                }
                "expire" -> {
                    expire = parsed.coerceAtLeast(0L)
                    matchedAny = true
                }
            }
        }
        if (!matchedAny) return null
        return SubscriptionUserInfo(
            upload = upload,
            download = download,
            total = total,
            expireEpochSec = expire,
        )
    }

    fun formatBytes(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        if (safe < 1024L) return "$safe B"
        val units = arrayOf("KB", "MB", "GB", "TB", "PB")
        var value = safe.toDouble()
        var idx = -1
        while (value >= 1024.0 && idx < units.lastIndex) {
            value /= 1024.0
            idx++
        }
        return if (value >= 100.0) {
            String.format(Locale.US, "%.0f %s", value, units[idx])
        } else if (value >= 10.0) {
            String.format(Locale.US, "%.1f %s", value, units[idx])
        } else {
            String.format(Locale.US, "%.2f %s", value, units[idx])
        }
    }

    fun parseStatusJson(json: String): TProxyStatus {
        val obj = extractJsonObject(json)
            ?: return TProxyStatus.failure("PARSE_ERROR", "模块未返回有效状态数据")
        return TProxyStatus(
            ok = obj.optBoolean("ok", false),
            running = obj.optBoolean("running", false),
            pid = obj.optInt("pid", 0),
            rulesActive = obj.optBoolean("rulesActive", false),
            tunPresent = obj.optBoolean("tunPresent", false),
            apiPort = obj.optInt("apiPort", 19097),
            mode = obj.optString("mode", "rule"),
            activeProfileId = obj.optString("activeProfileId", ""),
            activeProfileName = obj.optString("activeProfileName", ""),
            coreVersion = obj.optString("coreVersion", "unknown"),
            bypassCount = obj.optInt("bypassCount", 0),
            error = obj.optString("error", ""),
            message = obj.optString("message", ""),
        )
    }

    fun parseProfilesJson(json: String): List<ProfileItem> {
        val obj = extractJsonObject(json) ?: return emptyList()
        val arr = obj.optJSONArray("profiles") ?: return emptyList()
        val list = ArrayList<ProfileItem>(arr.length())
        for (i in 0 until arr.length()) {
            val p = arr.optJSONObject(i) ?: continue
            list.add(
                ProfileItem(
                    id = p.optString("id", ""),
                    name = p.optString("name", ""),
                    hasUrl = p.optBoolean("hasUrl", false),
                    updatedAt = p.optLong("updatedAt", 0L),
                    userinfo = p.optString("userinfo", ""),
                    sizeBytes = p.optLong("sizeBytes", 0L),
                    active = p.optBoolean("active", false),
                )
            )
        }
        return list.sortedWith(compareByDescending<ProfileItem> { it.active }.thenBy { it.name.lowercase(Locale.ROOT) })
    }

    fun parseRefreshJson(json: String): RefreshResult {
        val obj = extractJsonObject(json)
            ?: return RefreshResult(false, "", 0L, "", "PARSE_ERROR", "刷新未返回有效响应")
        return RefreshResult(
            ok = obj.optBoolean("ok", false),
            profileId = obj.optString("profileId", ""),
            updatedAt = obj.optLong("updatedAt", 0L),
            userinfo = obj.optString("userinfo", ""),
            error = obj.optString("error", ""),
            message = obj.optString("message", ""),
        )
    }

    fun parseBypassPackagesJson(json: String): List<String> {
        val obj = extractJsonObject(json) ?: return emptyList()
        val arr = obj.optJSONArray("packages") ?: return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val pkg = arr.optString(i, "").trim()
            if (pkg.isNotEmpty()) out.add(pkg)
        }
        return out
    }

    fun pickPrimaryNodeLabel(groups: List<ProxyGroup>, mode: String = "rule"): String {
        if (mode.equals("direct", ignoreCase = true)) return "直连"
        if (mode.equals("global", ignoreCase = true)) {
            val globalNow = groups.firstOrNull { it.name == "GLOBAL" }?.now.orEmpty()
            if (globalNow.isNotBlank()) return globalNow
        }
        val nonGlobalSelectors = groups.filter { it.selectable && it.name != "GLOBAL" && it.now.isNotBlank() }
        val preferred = nonGlobalSelectors.firstOrNull {
            !it.now.equals("DIRECT", ignoreCase = true) && !it.now.equals("REJECT", ignoreCase = true)
        }
        if (preferred != null) return preferred.now
        if (nonGlobalSelectors.isNotEmpty()) return nonGlobalSelectors.first().now
        return groups.firstOrNull { it.name != "GLOBAL" && it.now.isNotBlank() }?.now
            ?: groups.firstOrNull { it.now.isNotBlank() }?.now.orEmpty()
    }

    fun modeLabel(mode: String): String = when (mode.lowercase(Locale.ROOT)) {
        "global" -> "全局"
        "direct" -> "直连"
        else -> "规则"
    }

    fun formatTileSubtitle(status: TProxyStatus, primaryNode: String): String {
        if (!status.running) {
            if (status.rulesActive) {
                return "规则残留 · 点按修复"
            }
            return if (status.tunPresent) "需关闭 Clash VPN" else "已关闭"
        }
        if (!status.rulesActive) {
            return "规则未生效 · 点按恢复"
        }
        if (status.mode.equals("direct", ignoreCase = true)) {
            return "直连模式"
        }
        val mLabel = modeLabel(status.mode)
        return if (primaryNode.isNotBlank()) "$mLabel · $primaryNode" else "$mLabel · 运行中"
    }

    fun groupTypeLabel(type: String): String = when (type.lowercase(Locale.ROOT)) {
        "selector" -> "手动选择"
        "urltest" -> "自动测速"
        "fallback" -> "故障转移"
        else -> type
    }

    fun extractJsonObject(raw: String): JSONObject? {
        val trimmed = raw.trim()
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            try {
                return JSONObject(trimmed)
            } catch (_: Exception) {
            }
        }
        val lines = raw.lineSequence().map { it.trim() }.toList()
        for (i in lines.lastIndex downTo 0) {
            val line = lines[i]
            if (line.startsWith("{") && line.endsWith("}")) {
                try {
                    return JSONObject(line)
                } catch (_: Exception) {
                }
            }
        }
        val firstBrace = trimmed.indexOf('{')
        val lastBrace = trimmed.lastIndexOf('}')
        if (firstBrace >= 0 && lastBrace > firstBrace) {
            try {
                return JSONObject(trimmed.substring(firstBrace, lastBrace + 1))
            } catch (_: Exception) {
            }
        }
        return null
    }
}
