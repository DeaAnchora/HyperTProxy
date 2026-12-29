package com.chihayasoyo.tproxy

import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

object MihomoApiClient {

    private const val BASE_URL = "http://127.0.0.1:19097"

    @Volatile
    private var cachedSecret: String? = null

    fun invalidateSecret() {
        cachedSecret = null
    }

    private fun getOrLoadSecret(forceRefresh: Boolean = false): String {
        if (!forceRefresh) {
            cachedSecret?.let { return it }
        }
        val loaded = TProxyShellClient.getSecret()
            ?: throw IOException("无法读取 Mihomo API 密钥")
        cachedSecret = loaded
        return loaded
    }

    private data class HttpResp(val code: Int, val body: String)

    private fun request(
        method: String,
        pathWithQuery: String,
        jsonBody: String? = null,
        connectTimeoutMs: Int = 3000,
        readTimeoutMs: Int = 6000,
    ): HttpResp {
        var secret = getOrLoadSecret(forceRefresh = false)
        var resp = executeOnce(method, pathWithQuery, secret, jsonBody, connectTimeoutMs, readTimeoutMs)
        if (resp.code == 401 || resp.code == 403) {
            secret = getOrLoadSecret(forceRefresh = true)
            resp = executeOnce(method, pathWithQuery, secret, jsonBody, connectTimeoutMs, readTimeoutMs)
        }
        return resp
    }

    private fun executeOnce(
        method: String,
        pathWithQuery: String,
        secret: String,
        jsonBody: String?,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
    ): HttpResp {
        val conn = (URL("$BASE_URL$pathWithQuery").openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            useCaches = false
            setRequestProperty("Authorization", "Bearer $secret")
            setRequestProperty("Accept", "application/json")
            if (jsonBody != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            }
        }
        try {
            if (jsonBody != null) {
                conn.outputStream.use { os ->
                    os.write(jsonBody.toByteArray(StandardCharsets.UTF_8))
                }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }.orEmpty()
            return HttpResp(code, body)
        } finally {
            conn.disconnect()
        }
    }

    fun fetchProxies(): Pair<List<ProxyGroup>, Map<String, ProxyNode>> {
        val resp = request("GET", "/proxies")
        if (resp.code !in 200..299) {
            throw IOException("获取代理分组失败 (HTTP ${resp.code})")
        }
        return MihomoApiCodec.parseProxiesResponse(resp.body)
    }

    fun selectNode(groupName: String, nodeName: String): Boolean {
        val encodedGroup = MihomoApiCodec.encodePathSegment(groupName)
        val payload = JSONObject().put("name", nodeName).toString()
        val resp = request("PUT", "/proxies/$encodedGroup", jsonBody = payload)
        return resp.code in 200..299
    }

    fun testGroupDelay(
        groupName: String,
        url: String = "https://www.gstatic.com/generate_204",
        timeoutMs: Int = 5000,
    ): Map<String, Int> {
        val encodedGroup = MihomoApiCodec.encodePathSegment(groupName)
        val encodedUrl = MihomoApiCodec.encodePathSegment(url)
        val resp = request(
            method = "GET",
            pathWithQuery = "/group/$encodedGroup/delay?url=$encodedUrl&timeout=$timeoutMs",
            connectTimeoutMs = 4000,
            readTimeoutMs = timeoutMs + 8000,
        )
        if (resp.code !in 200..299) return emptyMap()
        return MihomoApiCodec.parseDelayMap(resp.body)
    }

    fun testNodeDelay(
        nodeName: String,
        url: String = "https://www.gstatic.com/generate_204",
        timeoutMs: Int = 5000,
    ): Int? {
        val encodedNode = MihomoApiCodec.encodePathSegment(nodeName)
        val encodedUrl = MihomoApiCodec.encodePathSegment(url)
        val resp = request(
            method = "GET",
            pathWithQuery = "/proxies/$encodedNode/delay?url=$encodedUrl&timeout=$timeoutMs",
            connectTimeoutMs = 4000,
            readTimeoutMs = timeoutMs + 4000,
        )
        if (resp.code !in 200..299) return null
        return MihomoApiCodec.parseSingleDelay(resp.body)
    }

    fun setMode(mode: String): Boolean {
        val payload = JSONObject().put("mode", mode).toString()
        val resp = request("PATCH", "/configs", jsonBody = payload)
        return resp.code in 200..299
    }
}
