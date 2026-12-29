package com.chihayasoyo.tproxy

import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.os.Process
import android.util.Base64
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
)

data class ImportResult(
    val ok: Boolean,
    val importedCount: Int,
    val activeProfileName: String,
    val message: String,
)

object TProxyShellClient {

    private const val CTL_PATH = "/data/adb/modules/mihomo_tproxy_ksu/bin/tproxy_ctl.sh"
    private const val CLASH_META_PKG_DIR = "/data/data/com.github.metacubex.clash.meta"
    private const val CLASH_META_MIRROR_DIR = "/data_mirror/data_ce/null/0/com.github.metacubex.clash.meta"
    private val CLASH_META_DIRS = listOf(CLASH_META_PKG_DIR, CLASH_META_MIRROR_DIR)
    private const val DATA_PROFILES_DIR = "/data/adb/mihomo_tproxy/profiles"
    private const val SUBSCRIPTION_USER_AGENT = "ClashMetaForAndroid/2.11.5"
    private const val MAX_SUBSCRIPTION_BYTES = 32L * 1024L * 1024L
    private val SAFE_ID_REGEX = Regex("^[A-Za-z0-9._-]{1,80}$")

    @Volatile
    internal var mountMasterSupported: Boolean = true

    internal data class HttpDownloadResult(
        val ok: Boolean,
        val userinfo: String = "",
        val error: String = "",
    )

    internal fun isMountMasterUnsupportedStderr(stderr: String): Boolean {
        if (stderr.isBlank()) return false
        val lower = stderr.lowercase(Locale.ROOT)
        return lower.contains("invalid option") ||
            lower.contains("unrecognized") ||
            lower.contains("unknown option") ||
            lower.contains("usage:")
    }

    internal fun shouldFallbackFromMountMaster(res: ShellResult): Boolean {
        return res.exitCode != 0 && res.stdout.isBlank() && isMountMasterUnsupportedStderr(res.stderr)
    }

    private fun runProcess(cmd: List<String>, timeoutSec: Long, failMsg: String): ShellResult {
        return try {
            val proc = ProcessBuilder(cmd).start()
            val stdoutBuf = StringBuilder()
            val stderrBuf = StringBuilder()
            val outThread = Thread {
                proc.inputStream.bufferedReader(StandardCharsets.UTF_8).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        if (stdoutBuf.isNotEmpty()) stdoutBuf.append('\n')
                        stdoutBuf.append(line)
                    }
                }
            }
            val errThread = Thread {
                proc.errorStream.bufferedReader(StandardCharsets.UTF_8).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        if (stderrBuf.isNotEmpty()) stderrBuf.append('\n')
                        stderrBuf.append(line)
                    }
                }
            }
            outThread.start()
            errThread.start()
            val finished = proc.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                outThread.join(500)
                errThread.join(500)
                return ShellResult(-1, stdoutBuf.toString(), "Command timed out")
            }
            outThread.join(1000)
            errThread.join(1000)
            ShellResult(proc.exitValue(), stdoutBuf.toString(), stderrBuf.toString())
        } catch (e: Exception) {
            ShellResult(-1, "", e.message ?: failMsg)
        }
    }

    private fun runSu(command: String, timeoutSec: Long = 20L): ShellResult {
        if (Process.myUid() == 0) {
            return runLocalSh(command, timeoutSec)
        }
        if (mountMasterSupported) {
            val res = runProcess(listOf("su", "-M", "-c", command), timeoutSec, "Root execution failed")
            if (!shouldFallbackFromMountMaster(res)) {
                return res
            }
            mountMasterSupported = false
        }
        return runProcess(listOf("su", "-c", command), timeoutSec, "Root execution failed")
    }

    private fun shellQuote(arg: String): String = "'${arg.replace("'", "'\"'\"'")}'"

    private fun runCtl(vararg args: String, timeoutSec: Long = 20L): ShellResult {
        val cmd = buildString {
            append("/system/bin/sh ")
            append(shellQuote(CTL_PATH))
            for (arg in args) {
                append(' ')
                append(shellQuote(arg))
            }
        }
        return runSu(cmd, timeoutSec)
    }

    private fun encodeB64(text: String): String {
        return Base64.encodeToString(text.toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
    }

    fun status(): TProxyStatus {
        val res = runCtl("status", timeoutSec = 10L)
        if (res.stdout.isBlank()) {
            return TProxyStatus.failure(
                "ROOT_OR_MODULE",
                "无法获取模块状态，请确认 KernelSU 模块已刷入并授予本应用 Root 权限",
            )
        }
        return MihomoApiCodec.parseStatusJson(res.stdout)
    }

    fun start(): TProxyStatus {
        val res = runCtl("start", timeoutSec = 25L)
        if (res.stdout.isBlank()) {
            return TProxyStatus.failure("START_ERROR", "启动命令未返回结果，请检查 Root 授权")
        }
        return MihomoApiCodec.parseStatusJson(res.stdout)
    }

    fun stop(): TProxyStatus {
        val res = runCtl("stop", timeoutSec = 15L)
        if (res.stdout.isBlank()) {
            return TProxyStatus.failure("STOP_ERROR", "关闭命令未返回结果，请检查 Root 授权")
        }
        return MihomoApiCodec.parseStatusJson(res.stdout)
    }

    fun toggle(): TProxyStatus {
        val res = runCtl("toggle", timeoutSec = 25L)
        if (res.stdout.isBlank()) {
            return TProxyStatus.failure("TOGGLE_ERROR", "切换代理状态失败，请检查 Root 授权")
        }
        return MihomoApiCodec.parseStatusJson(res.stdout)
    }

    fun setMode(mode: String): Pair<Boolean, String> {
        val res = runCtl("set-mode", mode, timeoutSec = 12L)
        return parseSimpleResult(res, "模式已切换")
    }

    fun listProfiles(): List<ProfileItem> {
        val res = runCtl("list-profiles", timeoutSec = 10L)
        return MihomoApiCodec.parseProfilesJson(res.stdout)
    }

    fun switchProfile(id: String): Pair<Boolean, String> {
        if (!SAFE_ID_REGEX.matches(id)) return Pair(false, "订阅 ID 非法")
        val res = runCtl("switch-profile", id, timeoutSec = 20L)
        return parseSimpleResult(res, "已切换订阅")
    }

    internal fun downloadSubscriptionToFile(
        initialUrl: String,
        outFile: File,
        connectTimeoutMs: Int = 15_000,
        readTimeoutMs: Int = 25_000,
        maxRedirects: Int = 6,
    ): HttpDownloadResult {
        var currentUrl = initialUrl.trim()
        if (!currentUrl.startsWith("http://", ignoreCase = true) &&
            !currentUrl.startsWith("https://", ignoreCase = true)
        ) {
            return HttpDownloadResult(false, error = "Unsupported URL scheme")
        }

        var redirects = 0
        while (true) {
            val urlObj = try {
                URL(currentUrl)
            } catch (e: Exception) {
                return HttpDownloadResult(false, error = "Invalid URL: ${e.message}")
            }
            val protocol = urlObj.protocol.lowercase(Locale.ROOT)
            if (protocol != "http" && protocol != "https") {
                return HttpDownloadResult(false, error = "Disallowed protocol: $protocol")
            }

            val conn = (urlObj.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = false
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                useCaches = false
                setRequestProperty("User-Agent", SUBSCRIPTION_USER_AGENT)
                setRequestProperty("Accept", "*/*")
            }
            try {
                val code = conn.responseCode
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    val location = conn.getHeaderField("Location")?.trim().orEmpty()
                    if (location.isEmpty()) {
                        return HttpDownloadResult(false, error = "Redirect without Location (HTTP $code)")
                    }
                    if (redirects >= maxRedirects) {
                        return HttpDownloadResult(false, error = "Too many redirects")
                    }
                    val nextUrl = try {
                        URL(urlObj, location)
                    } catch (e: Exception) {
                        return HttpDownloadResult(false, error = "Invalid redirect URL: ${e.message}")
                    }
                    val nextProto = nextUrl.protocol.lowercase(Locale.ROOT)
                    if (nextProto != "http" && nextProto != "https") {
                        return HttpDownloadResult(false, error = "Disallowed redirect protocol: $nextProto")
                    }
                    if (protocol == "https" && nextProto == "http") {
                        return HttpDownloadResult(false, error = "Blocked insecure redirect from https to http")
                    }
                    currentUrl = nextUrl.toString()
                    redirects++
                    continue
                }

                if (code !in 200..299) {
                    return HttpDownloadResult(false, error = "HTTP $code")
                }

                var userinfo = ""
                for ((k, values) in conn.headerFields) {
                    if (k != null && k.equals("subscription-userinfo", ignoreCase = true) && values != null) {
                        for (v in values) {
                            val trimmed = v?.trim().orEmpty()
                            if (trimmed.isNotEmpty()) {
                                userinfo = trimmed
                            }
                        }
                    }
                }

                outFile.parentFile?.mkdirs()
                var totalBytes = 0L
                conn.inputStream.use { input ->
                    outFile.outputStream().use { output ->
                        val buf = ByteArray(8192)
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            totalBytes += n
                            if (totalBytes > MAX_SUBSCRIPTION_BYTES) {
                                return HttpDownloadResult(false, error = "Subscription exceeds size limit")
                            }
                            output.write(buf, 0, n)
                        }
                        output.flush()
                    }
                }

                if (totalBytes <= 0L || !outFile.exists() || outFile.length() == 0L) {
                    return HttpDownloadResult(false, error = "Empty subscription response")
                }
                return HttpDownloadResult(true, userinfo = userinfo)
            } catch (e: Exception) {
                return HttpDownloadResult(false, error = "${e.javaClass.simpleName}: ${e.message}")
            } finally {
                conn.disconnect()
            }
        }
    }

    private fun getProfileUrl(id: String?): Pair<String, String>? {
        val res = if (id.isNullOrBlank()) {
            runCtl("get-profile-url", timeoutSec = 10L)
        } else {
            if (!SAFE_ID_REGEX.matches(id)) return null
            runCtl("get-profile-url", id, timeoutSec = 10L)
        }
        val obj = MihomoApiCodec.extractJsonObject(res.stdout) ?: return null
        if (!obj.optBoolean("ok", false)) return null
        val profileId = obj.optString("profileId", "").trim()
        val url = obj.optString("url", "").trim()
        if (profileId.isEmpty() || url.isEmpty()) return null
        return Pair(profileId, url)
    }

    fun refreshProfile(
        id: String? = null,
        context: Context? = null,
        fallbackUrl: String? = null,
    ): RefreshResult {
        val res = if (id.isNullOrBlank()) {
            runCtl("refresh", timeoutSec = 60L)
        } else {
            if (!SAFE_ID_REGEX.matches(id)) {
                return RefreshResult(false, id, 0L, "", "INVALID_ID", "订阅 ID 非法")
            }
            runCtl("refresh", id, timeoutSec = 60L)
        }
        if (res.stdout.isBlank()) {
            return RefreshResult(false, id.orEmpty(), 0L, "", "TIMEOUT", "订阅刷新超时或 Root 未授权")
        }
        val parsed = MihomoApiCodec.parseRefreshJson(res.stdout)
        if (parsed.ok || parsed.error != "DOWNLOAD_FAILED" || context == null) {
            return parsed
        }
        return refreshProfileViaAppHttp(id, context, fallbackUrl, parsed)
    }

    private fun refreshProfileViaAppHttp(
        id: String?,
        context: Context,
        fallbackUrl: String?,
        shellFailure: RefreshResult,
    ): RefreshResult {
        val resolved = if (!id.isNullOrBlank() && !fallbackUrl.isNullOrBlank()) {
            Pair(id, fallbackUrl.trim())
        } else {
            getProfileUrl(id)
        } ?: return shellFailure

        val (targetId, targetUrl) = resolved
        if (!SAFE_ID_REGEX.matches(targetId)) {
            return shellFailure
        }
        if (!targetUrl.startsWith("http://", ignoreCase = true) &&
            !targetUrl.startsWith("https://", ignoreCase = true)
        ) {
            return shellFailure
        }

        val tmpFile = File(
            context.noBackupFilesDir,
            "sub_dl_${System.currentTimeMillis()}_${UUID.randomUUID().toString().take(8)}.yaml",
        )
        try {
            val dl = downloadSubscriptionToFile(targetUrl, tmpFile)
            if (!dl.ok) {
                android.util.Log.e("HyperTProxy", "App HTTP fallback download failed id=$targetId err=${dl.error}")
                return shellFailure
            }
            val installRes = if (dl.userinfo.isNotBlank()) {
                runCtl("install-raw", targetId, tmpFile.absolutePath, encodeB64(dl.userinfo), timeoutSec = 45L)
            } else {
                runCtl("install-raw", targetId, tmpFile.absolutePath, timeoutSec = 45L)
            }
            if (installRes.stdout.isBlank()) {
                android.util.Log.e(
                    "HyperTProxy",
                    "App HTTP fallback install-raw empty stdout id=$targetId rc=${installRes.exitCode} err=${installRes.stderr}",
                )
                return RefreshResult(false, targetId, 0L, "", "INSTALL_FAILED", "订阅已下载但导入内核失败")
            }
            return MihomoApiCodec.parseRefreshJson(installRes.stdout)
        } catch (e: Exception) {
            android.util.Log.e(
                "HyperTProxy",
                "App HTTP fallback exception id=$targetId: ${e.javaClass.simpleName}: ${e.message}",
            )
            return shellFailure
        } finally {
            try {
                if (tmpFile.exists()) tmpFile.delete()
            } catch (_: Exception) {
            }
        }
    }

    fun saveProfile(id: String, name: String, url: String, updatedMs: Long? = null): Pair<Boolean, String> {
        if (!SAFE_ID_REGEX.matches(id)) return Pair(false, "订阅 ID 非法")
        val res = if (updatedMs != null && updatedMs > 0L) {
            runCtl("save-profile", id, encodeB64(name), encodeB64(url), updatedMs.toString(), timeoutSec = 12L)
        } else {
            runCtl("save-profile", id, encodeB64(name), encodeB64(url), timeoutSec = 12L)
        }
        return parseSimpleResult(res, "订阅已保存")
    }

    fun deleteProfile(id: String): Pair<Boolean, String> {
        if (!SAFE_ID_REGEX.matches(id)) return Pair(false, "订阅 ID 非法")
        val res = runCtl("delete-profile", id, timeoutSec = 12L)
        return parseSimpleResult(res, "订阅已删除")
    }

    fun getSecret(): String? {
        val res = runCtl("get-secret", timeoutSec = 8L)
        if (res.exitCode != 0) return null
        val secret = res.stdout.trim()
        return if (secret.length >= 16) secret else null
    }

    fun getBypassPackages(): List<String> {
        val res = runCtl("get-bypass", timeoutSec = 10L)
        return MihomoApiCodec.parseBypassPackagesJson(res.stdout)
    }

    fun setBypassPackages(packages: List<String>): Pair<Boolean, String> {
        val joined = packages.asSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .joinToString("\n")
        val res = runCtl("set-bypass", encodeB64(joined), timeoutSec = 15L)
        return parseSimpleResult(res, "分应用绕过列表已更新")
    }

    fun applyBypass(): Pair<Boolean, String> {
        val res = runCtl("apply-bypass", timeoutSec = 15L)
        return parseSimpleResult(res, "已刷新绕过规则")
    }

    private data class ClashMetaRow(
        val uuid: String,
        val name: String,
        val source: String,
        val activeFlag: Boolean,
        val userinfo: String = "",
    )

    /**
     * Safely imports Clash Meta for Android profiles on-device by copying its SQLite database
     * (including WAL) into app-created files (preserving exact SELinux MLS context), opening
     * the temp copy read-write so SQLite replays WAL cleanly, copying raw YAML files into
     * `/data/adb/mihomo_tproxy/profiles/<uuid>/`, and always deleting the temporary DB copy.
     */
    fun importFromClashMeta(context: Context): ImportResult {
        val tmpDir = File(context.noBackupFilesDir, "clash_import_tmp")
        return importFromClashMetaUsingTempDir(tmpDir, runningAsRoot = false)
    }

    /**
     * CLI entry helper for running on-device import directly as root via `app_process`.
     */
    fun importFromClashMetaAsRoot(): ImportResult {
        val tmpDir = File("/data/adb/mihomo_tproxy/runtime/_clash_import_tmp")
        return importFromClashMetaUsingTempDir(tmpDir, runningAsRoot = true)
    }

    private fun importFromClashMetaUsingTempDir(tmpDir: File, runningAsRoot: Boolean): ImportResult {
        var db: SQLiteDatabase? = null
        try {
            tmpDir.deleteRecursively()
            if (!tmpDir.mkdirs() && !tmpDir.exists()) {
                return ImportResult(false, 0, "", "无法创建临时导入目录")
            }

            val tmpDbFile = File(tmpDir, "profiles")
            val tmpWalFile = File(tmpDir, "profiles-wal")
            val tmpDbPath = tmpDbFile.absolutePath
            val tmpWalPath = tmpWalFile.absolutePath

            // Pre-create target files from this process so they inherit our exact UID and SELinux MLS category.
            if (!runningAsRoot) {
                tmpDbFile.writeBytes(ByteArray(0))
                tmpWalFile.writeBytes(ByteArray(0))
            }

            val uid = Process.myUid()
            val clashDirsQuoted = CLASH_META_DIRS.joinToString(" ") { shellQuote(it) }
            val copyCmd = buildString {
                append("CLASH_DIR=''; SRC=''; ")
                append("for d in ").append(clashDirsQuoted).append("; do ")
                append("if [ -f \"\$d/databases/profiles\" ]; then CLASH_DIR=\"\$d\"; SRC=\"\$d/databases/profiles\"; break; ")
                append("elif [ -f \"\$d/databases/profiles.db\" ]; then CLASH_DIR=\"\$d\"; SRC=\"\$d/databases/profiles.db\"; break; fi; ")
                append("done; ")
                append("[ -n \"\$SRC\" ] || exit 44; ")
                if (runningAsRoot) {
                    append("cp -f \"\$SRC\" ").append(shellQuote(tmpDbPath)).append(" && ")
                    append("chmod 600 ").append(shellQuote(tmpDbPath)).append("; ")
                    append("if [ -f \"\${SRC}-wal\" ]; then ")
                    append("cp -f \"\${SRC}-wal\" ").append(shellQuote(tmpWalPath)).append(" && ")
                    append("chmod 600 ").append(shellQuote(tmpWalPath)).append("; fi")
                } else {
                    // Stream bytes in-place to preserve pre-created file inode, owner, and SELinux MLS context.
                    append("cat \"\$SRC\" > ").append(shellQuote(tmpDbPath)).append(" || exit 45; ")
                    append("chown $uid:$uid ").append(shellQuote(tmpDbPath)).append(" 2>/dev/null; ")
                    append("chmod 600 ").append(shellQuote(tmpDbPath)).append(" 2>/dev/null; ")
                    append("if [ -f \"\${SRC}-wal\" ]; then ")
                    append("cat \"\${SRC}-wal\" > ").append(shellQuote(tmpWalPath)).append(" && ")
                    append("chown $uid:$uid ").append(shellQuote(tmpWalPath)).append(" 2>/dev/null && ")
                    append("chmod 600 ").append(shellQuote(tmpWalPath)).append(" 2>/dev/null; ")
                    append("else rm -f ").append(shellQuote(tmpWalPath)).append("; fi")
                }
            }

            val copyRes = if (runningAsRoot) {
                runLocalSh(copyCmd, timeoutSec = 15L)
            } else {
                runSu(copyCmd, timeoutSec = 15L)
            }
            if (copyRes.exitCode == 44) {
                android.util.Log.e(
                    "HyperTProxy",
                    "Import DB not found (rc=44, mountMaster=$mountMasterSupported, err=${copyRes.stderr})",
                )
                return ImportResult(false, 0, "", "未检测到 Clash Meta 的订阅数据库，请确认已安装并存在订阅")
            }
            if (copyRes.exitCode != 0 || !tmpDbFile.exists() || tmpDbFile.length() == 0L) {
                android.util.Log.e(
                    "HyperTProxy",
                    "Import copy failed rc=${copyRes.exitCode} exists=${tmpDbFile.exists()} len=${tmpDbFile.length()} err=${copyRes.stderr}",
                )
                return ImportResult(false, 0, "", "读取 Clash Meta 数据库失败，请确认 Root 权限")
            }
            if (tmpWalFile.exists() && tmpWalFile.length() == 0L) {
                tmpWalFile.delete()
            }

            // Open the temporary copy READWRITE so SQLite can cleanly replay profiles-wal and build -shm.
            db = SQLiteDatabase.openDatabase(tmpDbPath, null, SQLiteDatabase.OPEN_READWRITE)
            val rows = readClashMetaProfiles(db)
            db.close()
            db = null

            if (rows.isEmpty()) {
                android.util.Log.e("HyperTProxy", "Import found 0 profile rows in Clash Meta database")
                return ImportResult(false, 0, "", "Clash Meta 中未找到可导入的订阅记录")
            }

            // Detect active profile by matching md5 of processing/config.yaml
            val md5Cmd = buildString {
                append("CLASH_DIR=''; ")
                append("for d in ").append(clashDirsQuoted).append("; do ")
                append("if [ -f \"\$d/files/processing/config.yaml\" ]; then CLASH_DIR=\"\$d\"; break; fi; ")
                append("done; ")
                append("if [ -n \"\$CLASH_DIR\" ]; then md5sum \"\$CLASH_DIR/files/processing/config.yaml\" | cut -d' ' -f1; fi")
            }
            val processingMd5 = (if (runningAsRoot) runLocalSh(md5Cmd, 8L) else runSu(md5Cmd, 8L)).stdout.trim()

            var importedCount = 0
            var matchedActiveId = ""
            var matchedActiveName = ""
            var firstImportedId = ""
            var firstImportedName = ""
            val nowMs = System.currentTimeMillis()

            for (row in rows) {
                val safeId = sanitizeProfileId(row.uuid)
                if (safeId.isEmpty()) continue
                val relImportedYaml = "files/imported/${row.uuid}/config.yaml"
                val checkCmd = buildString {
                    append("CLASH_DIR=''; ")
                    append("for d in ").append(clashDirsQuoted).append("; do ")
                    append("if [ -s \"\$d/\"").append(shellQuote(relImportedYaml)).append(" ]; then CLASH_DIR=\"\$d\"; break; fi; ")
                    append("done; ")
                    append("if [ -n \"\$CLASH_DIR\" ]; then md5sum \"\$CLASH_DIR/\"").append(shellQuote(relImportedYaml)).append(" | cut -d' ' -f1; fi")
                }
                val checkYaml = if (runningAsRoot) runLocalSh(checkCmd, 8L) else runSu(checkCmd, 8L)
                val yamlMd5 = checkYaml.stdout.trim()
                if (yamlMd5.isEmpty()) {
                    android.util.Log.e(
                        "HyperTProxy",
                        "Import skipped id=$safeId: imported config.yaml missing or empty (rc=${checkYaml.exitCode} err=${checkYaml.stderr})",
                    )
                    continue
                }

                val remoteUrl = if (
                    row.source.startsWith("http://", ignoreCase = true) ||
                    row.source.startsWith("https://", ignoreCase = true)
                ) row.source else ""

                val displayName = row.name.ifBlank { safeId }
                val saved = saveProfile(safeId, displayName, remoteUrl, nowMs)
                if (!saved.first) {
                    android.util.Log.e("HyperTProxy", "Import saveProfile failed id=$safeId msg=${saved.second}")
                    continue
                }

                val dstYaml = "$DATA_PROFILES_DIR/$safeId/raw.yaml"
                val cpCmd = buildString {
                    append("CLASH_DIR=''; ")
                    append("for d in ").append(clashDirsQuoted).append("; do ")
                    append("if [ -s \"\$d/\"").append(shellQuote(relImportedYaml)).append(" ]; then CLASH_DIR=\"\$d\"; break; fi; ")
                    append("done; ")
                    append("[ -n \"\$CLASH_DIR\" ] || exit 44; ")
                    append("cp -f \"\$CLASH_DIR/\"").append(shellQuote(relImportedYaml)).append(' ').append(shellQuote(dstYaml))
                    append(" && chmod 600 ").append(shellQuote(dstYaml))
                    if (row.userinfo.isNotBlank()) {
                        val metaPath = "$DATA_PROFILES_DIR/$safeId/meta.env"
                        append(" && if [ -f ").append(shellQuote(metaPath)).append(" ]; then ")
                        append("grep -v '^USERINFO=' ").append(shellQuote(metaPath)).append(" > ").append(shellQuote("$metaPath.u"))
                        append(" && printf 'USERINFO=%s\\n' ").append(shellQuote(row.userinfo)).append(" >> ").append(shellQuote("$metaPath.u"))
                        append(" && mv -f ").append(shellQuote("$metaPath.u")).append(' ').append(shellQuote(metaPath))
                        append(" && chmod 600 ").append(shellQuote(metaPath))
                        append("; fi")
                    }
                }
                val cpYaml = if (runningAsRoot) runLocalSh(cpCmd, 10L) else runSu(cpCmd, 10L)
                if (cpYaml.exitCode != 0) {
                    android.util.Log.e(
                        "HyperTProxy",
                        "Import cpYaml failed id=$safeId rc=${cpYaml.exitCode} err=${cpYaml.stderr}",
                    )
                    continue
                }

                importedCount++
                if (firstImportedId.isEmpty()) {
                    firstImportedId = safeId
                    firstImportedName = displayName
                }
                if (matchedActiveId.isEmpty() && (row.activeFlag || (processingMd5.isNotEmpty() && processingMd5 == yamlMd5))) {
                    matchedActiveId = safeId
                    matchedActiveName = displayName
                }
            }

            if (importedCount == 0) {
                android.util.Log.e("HyperTProxy", "Import finished with importedCount=0 (rows=${rows.size})")
                return ImportResult(false, 0, "", "未找到可用的 Clash Meta 配置文件 (config.yaml)")
            }

            val currentStatus = status()
            val targetId = when {
                matchedActiveId.isNotEmpty() -> matchedActiveId
                currentStatus.activeProfileId.isBlank() -> firstImportedId
                else -> ""
            }
            var finalActiveName = matchedActiveName.ifBlank { firstImportedName }
            if (targetId.isNotEmpty()) {
                val switched = switchProfile(targetId)
                if (!switched.first && currentStatus.activeProfileId.isNotBlank()) {
                    finalActiveName = currentStatus.activeProfileName
                }
            } else {
                finalActiveName = currentStatus.activeProfileName
            }

            return ImportResult(
                ok = true,
                importedCount = importedCount,
                activeProfileName = finalActiveName,
                message = "成功导入 $importedCount 个订阅" +
                    if (finalActiveName.isNotBlank()) "，当前已选用「$finalActiveName」" else "",
            )
        } catch (e: Exception) {
            android.util.Log.e("HyperTProxy", "Import exception: ${e.javaClass.simpleName}: ${e.message}")
            return ImportResult(false, 0, "", "导入异常：${e.message ?: "未知错误"}")
        } finally {
            try {
                db?.close()
            } catch (_: Exception) {
            }
            tmpDir.deleteRecursively()
        }
    }

    private fun runLocalSh(command: String, timeoutSec: Long = 20L): ShellResult {
        return runProcess(listOf("/system/bin/sh", "-c", command), timeoutSec, "Shell execution failed")
    }

    private fun readClashMetaProfiles(db: SQLiteDatabase): List<ClashMetaRow> {
        val tables = ArrayList<String>()
        db.rawQuery("SELECT name FROM sqlite_master WHERE type='table'", null).use { c ->
            while (c.moveToNext()) {
                val tbl = c.getString(0) ?: continue
                if (!tbl.startsWith("sqlite_") && tbl != "android_metadata" && tbl != "room_master_table") {
                    tables.add(tbl)
                }
            }
        }
        val orderedTables = tables.sortedBy { if (it.equals("imported", ignoreCase = true)) 0 else 1 }

        for (tbl in orderedTables) {
            val cols = LinkedHashMap<String, String>()
            db.rawQuery("PRAGMA table_info(\"$tbl\")", null).use { c ->
                val nameIdx = c.getColumnIndex("name")
                while (c.moveToNext()) {
                    if (nameIdx >= 0) {
                        val col = c.getString(nameIdx) ?: continue
                        cols[col.lowercase(Locale.ROOT)] = col
                    }
                }
            }
            val uuidCol = cols["uuid"] ?: continue
            val nameCol = cols["name"] ?: continue
            val sourceCol = cols["source"] ?: continue
            val activeCol = cols["active"]
            val uploadCol = cols["upload"]
            val downloadCol = cols["download"]
            val totalCol = cols["total"]
            val expireCol = cols["expire"]

            val selectCols = ArrayList<String>()
            selectCols.add("\"$uuidCol\"")
            selectCols.add("\"$nameCol\"")
            selectCols.add("\"$sourceCol\"")
            val activeIdx = if (activeCol != null) { selectCols.add("\"$activeCol\""); selectCols.lastIndex } else -1
            val upIdx = if (uploadCol != null) { selectCols.add("\"$uploadCol\""); selectCols.lastIndex } else -1
            val downIdx = if (downloadCol != null) { selectCols.add("\"$downloadCol\""); selectCols.lastIndex } else -1
            val totalIdx = if (totalCol != null) { selectCols.add("\"$totalCol\""); selectCols.lastIndex } else -1
            val expIdx = if (expireCol != null) { selectCols.add("\"$expireCol\""); selectCols.lastIndex } else -1

            val rows = ArrayList<ClashMetaRow>()
            db.rawQuery("SELECT ${selectCols.joinToString(", ")} FROM \"$tbl\"", null).use { c ->
                while (c.moveToNext()) {
                    val uuid = readUuidColumn(c, 0) ?: continue
                    val name = c.getString(1)?.trim().orEmpty()
                    val source = c.getString(2)?.trim().orEmpty()
                    val active = activeIdx >= 0 && c.getInt(activeIdx) != 0
                    val up = if (upIdx >= 0) c.getLong(upIdx) else 0L
                    val down = if (downIdx >= 0) c.getLong(downIdx) else 0L
                    val tot = if (totalIdx >= 0) c.getLong(totalIdx) else 0L
                    val expRaw = if (expIdx >= 0) c.getLong(expIdx) else 0L
                    val expSec = if (expRaw > 10_000_000_000L) expRaw / 1000L else expRaw
                    val userinfo = if (tot > 0L || up > 0L || down > 0L || expSec > 0L) {
                        "upload=$up; download=$down; total=$tot; expire=$expSec"
                    } else ""
                    rows.add(ClashMetaRow(uuid = uuid, name = name, source = source, activeFlag = active, userinfo = userinfo))
                }
            }
            if (rows.isNotEmpty()) return rows
        }
        return emptyList()
    }

    private fun readUuidColumn(cursor: Cursor, index: Int): String? {
        return when (cursor.getType(index)) {
            Cursor.FIELD_TYPE_STRING -> cursor.getString(index)?.trim()?.takeIf { it.isNotEmpty() }
            Cursor.FIELD_TYPE_BLOB -> {
                val bytes = cursor.getBlob(index)
                if (bytes != null && bytes.size == 16) {
                    val bb = ByteBuffer.wrap(bytes)
                    UUID(bb.long, bb.long).toString()
                } else {
                    null
                }
            }
            else -> null
        }
    }

    private fun sanitizeProfileId(raw: String): String {
        val cleaned = raw.trim().replace(Regex("[^A-Za-z0-9._-]"), "_")
        return if (SAFE_ID_REGEX.matches(cleaned) && cleaned != "." && cleaned != "..") cleaned else ""
    }

    private fun parseSimpleResult(res: ShellResult, defaultOkMsg: String): Pair<Boolean, String> {
        val obj = MihomoApiCodec.extractJsonObject(res.stdout)
            ?: return Pair(false, if (res.exitCode == 0) "操作未返回状态" else "Root 执行失败，请检查授权")
        val ok = obj.optBoolean("ok", false)
        val msg = obj.optString("message", "").ifBlank { if (ok) defaultOkMsg else "操作失败" }
        return Pair(ok, msg)
    }
}

object TProxyImportCli {
    @JvmStatic
    fun main(args: Array<String>) {
        val res = TProxyShellClient.importFromClashMetaAsRoot()
        println("IMPORT_OK=${res.ok} COUNT=${res.importedCount} ACTIVE=${res.activeProfileName} MSG=${res.message}")
        if (!res.ok) System.exit(1)
    }
}
