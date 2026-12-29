package com.chihayasoyo.tproxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketException
import java.nio.charset.StandardCharsets
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean

class TProxyShellClientTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun shouldFallbackFromMountMaster_matchesOnlyUnsupportedOptionWithEmptyStdout() {
        assertTrue(
            TProxyShellClient.shouldFallbackFromMountMaster(
                ShellResult(1, "", "su: invalid option -- M"),
            )
        )
        assertTrue(
            TProxyShellClient.shouldFallbackFromMountMaster(
                ShellResult(2, "   ", "su: unrecognized option '-M'"),
            )
        )
        assertTrue(
            TProxyShellClient.shouldFallbackFromMountMaster(
                ShellResult(1, "", "unknown option: -M"),
            )
        )
        assertTrue(
            TProxyShellClient.shouldFallbackFromMountMaster(
                ShellResult(1, "", "Usage: su [options] [command]"),
            )
        )

        // Must NOT fall back on normal command failures, non-empty stdout, or exitCode 44
        assertFalse(
            TProxyShellClient.shouldFallbackFromMountMaster(
                ShellResult(0, "", "Usage: something"),
            )
        )
        assertFalse(
            TProxyShellClient.shouldFallbackFromMountMaster(
                ShellResult(1, "{\"ok\":false}", "Usage: su"),
            )
        )
        assertFalse(
            TProxyShellClient.shouldFallbackFromMountMaster(
                ShellResult(44, "", ""),
            )
        )
        assertFalse(
            TProxyShellClient.shouldFallbackFromMountMaster(
                ShellResult(1, "", "Permission denied"),
            )
        )
    }

    @Test
    fun downloadSubscriptionToFile_downloadsYamlCapturesUserinfoAndFollowsRedirects() {
        val seenUserAgents = Collections.synchronizedList(ArrayList<String>())
        val yamlBody = "proxies:\n  - name: HK-01\n    type: vless\nrules:\n  - MATCH,DIRECT\n"
        val yamlBytes = yamlBody.toByteArray(StandardCharsets.UTF_8)
        val userinfoHeader = "upload=1024; download=2048; total=1048576; expire=1900000000"

        val serverSocket = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)
        val serverThread = Thread {
            while (running.get()) {
                val client = try {
                    serverSocket.accept()
                } catch (_: SocketException) {
                    break
                } catch (_: Exception) {
                    break
                }
                try {
                    client.soTimeout = 5000
                    val reader = BufferedReader(InputStreamReader(client.getInputStream(), StandardCharsets.US_ASCII))
                    val requestLine = reader.readLine() ?: continue
                    val path = requestLine.split(' ').getOrNull(1).orEmpty()
                    var ua = ""
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        val colon = line.indexOf(':')
                        if (colon > 0) {
                            val key = line.substring(0, colon).trim()
                            val value = line.substring(colon + 1).trim()
                            if (key.equals("User-Agent", ignoreCase = true)) {
                                ua = value
                            }
                        }
                    }
                    if (path == "/direct" || path == "/redir302" || path == "/redir307") {
                        seenUserAgents.add(ua)
                    }

                    val out = client.getOutputStream()
                    when (path) {
                        "/direct" -> {
                            val hdr = buildString {
                                append("HTTP/1.1 200 OK\r\n")
                                append("Content-Type: text/plain; charset=utf-8\r\n")
                                append("subscription-userinfo: ").append(userinfoHeader).append("\r\n")
                                append("Content-Length: ").append(yamlBytes.size).append("\r\n")
                                append("Connection: close\r\n\r\n")
                            }
                            out.write(hdr.toByteArray(StandardCharsets.US_ASCII))
                            out.write(yamlBytes)
                        }
                        "/redir302" -> {
                            val hdr = "HTTP/1.1 302 Found\r\nLocation: /redir307\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            out.write(hdr.toByteArray(StandardCharsets.US_ASCII))
                        }
                        "/redir307" -> {
                            val hdr = "HTTP/1.1 307 Temporary Redirect\r\nLocation: /direct\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            out.write(hdr.toByteArray(StandardCharsets.US_ASCII))
                        }
                        "/empty" -> {
                            val hdr = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            out.write(hdr.toByteArray(StandardCharsets.US_ASCII))
                        }
                        "/notfound" -> {
                            val hdr = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            out.write(hdr.toByteArray(StandardCharsets.US_ASCII))
                        }
                        "/loop" -> {
                            val hdr = "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            out.write(hdr.toByteArray(StandardCharsets.US_ASCII))
                        }
                        else -> {
                            val hdr = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            out.write(hdr.toByteArray(StandardCharsets.US_ASCII))
                        }
                    }
                    out.flush()
                } catch (_: Exception) {
                } finally {
                    try {
                        client.close()
                    } catch (_: Exception) {
                    }
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        try {
            val base = "http://127.0.0.1:${serverSocket.localPort}"

            // 1. Direct download
            val directFile = File(tempFolder.root, "direct.yaml")
            val directRes = TProxyShellClient.downloadSubscriptionToFile("$base/direct", directFile)
            assertTrue(directRes.error, directRes.ok)
            assertEquals(userinfoHeader, directRes.userinfo)
            assertEquals(yamlBody, directFile.readText(StandardCharsets.UTF_8))

            // 2. Chained 302 -> 307 -> 200 redirect
            val redirFile = File(tempFolder.root, "redir.yaml")
            val redirRes = TProxyShellClient.downloadSubscriptionToFile("$base/redir302", redirFile)
            assertTrue(redirRes.error, redirRes.ok)
            assertEquals(userinfoHeader, redirRes.userinfo)
            assertEquals(yamlBody, redirFile.readText(StandardCharsets.UTF_8))
            assertEquals(4, seenUserAgents.size)
            assertTrue(seenUserAgents.all { it == "ClashMetaForAndroid/2.11.5" })

            // 3. Empty body fails
            val emptyFile = File(tempFolder.root, "empty.yaml")
            val emptyRes = TProxyShellClient.downloadSubscriptionToFile("$base/empty", emptyFile)
            assertFalse(emptyRes.ok)

            // 4. 404 fails
            val nfFile = File(tempFolder.root, "nf.yaml")
            val nfRes = TProxyShellClient.downloadSubscriptionToFile("$base/notfound", nfFile)
            assertFalse(nfRes.ok)
            assertTrue(nfRes.error.contains("404"))

            // 5. Redirect loop fails cleanly
            val loopFile = File(tempFolder.root, "loop.yaml")
            val loopRes = TProxyShellClient.downloadSubscriptionToFile("$base/loop", loopFile, maxRedirects = 3)
            assertFalse(loopRes.ok)
            assertTrue(loopRes.error.contains("redirects"))

            // 6. Disallowed scheme fails cleanly
            val badFile = File(tempFolder.root, "bad.yaml")
            val badRes = TProxyShellClient.downloadSubscriptionToFile("file:///etc/hosts", badFile)
            assertFalse(badRes.ok)
        } finally {
            running.set(false)
            try {
                serverSocket.close()
            } catch (_: Exception) {
            }
            serverThread.join(2000)
        }
    }
}
