package com.chihayasoyo.tproxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MihomoApiCodecTest {

    @Test
    fun encodePathSegment_usesPercent20AndUtf8ForSpacesCjkEmoji() {
        assertEquals("Proxy", MihomoApiCodec.encodePathSegment("Proxy"))
        assertEquals("HK%20Node-01_~1.0", MihomoApiCodec.encodePathSegment("HK Node-01_~1.0"))
        assertFalse(MihomoApiCodec.encodePathSegment("A B").contains("+"))
        assertEquals(
            "%F0%9F%9A%80%20%E8%8A%82%E7%82%B9%E9%80%89%E6%8B%A9",
            MihomoApiCodec.encodePathSegment("🚀 节点选择"),
        )
        assertEquals("a%2Fb%3Fc%3Dd", MihomoApiCodec.encodePathSegment("a/b?c=d"))
    }

    @Test
    fun parseProxiesResponse_preservesGlobalOrderAndParsesTypesAndDelays() {
        val sample = """
            {
              "proxies": {
                "DIRECT": { "type": "Direct", "history": [] },
                "REJECT": { "type": "Reject", "history": [] },
                "HK 01": {
                  "type": "VLESS",
                  "history": [
                    {"time": "2026-01-01T00:00:00Z", "delay": 88},
                    {"time": "2026-01-01T00:01:00Z", "delay": 0}
                  ]
                },
                "JP 01": {
                  "type": "Trojan",
                  "history": [
                    {"time": "2026-01-01T00:00:00Z", "delay": 145},
                    {"time": "2026-01-01T00:01:00Z", "delay": 122}
                  ]
                },
                "🚀 节点选择": {
                  "type": "Selector",
                  "now": "HK 01",
                  "all": ["♻️ 自动选择", "HK 01", "JP 01", "DIRECT"]
                },
                "♻️ 自动选择": {
                  "type": "URLTest",
                  "now": "JP 01",
                  "all": ["HK 01", "JP 01"]
                },
                "🛡️ 故障转移": {
                  "type": "Fallback",
                  "now": "HK 01",
                  "all": ["HK 01", "JP 01"]
                },
                "GLOBAL": {
                  "type": "Selector",
                  "now": "🚀 节点选择",
                  "all": ["🚀 节点选择", "♻️ 自动选择", "🛡️ 故障转移", "HK 01", "JP 01", "DIRECT"]
                }
              }
            }
        """.trimIndent()

        val (groups, nodes) = MihomoApiCodec.parseProxiesResponse(sample)
        assertEquals(listOf("🚀 节点选择", "♻️ 自动选择", "🛡️ 故障转移", "GLOBAL"), groups.map { it.name })
        assertTrue(groups[0].selectable)
        assertFalse(groups[1].selectable)
        assertFalse(groups[2].selectable)
        assertTrue(groups[3].selectable)

        assertEquals("HK 01", groups[0].now)
        assertEquals(4, groups[0].all.size)
        assertEquals(88, nodes["HK 01"]?.delayMs)
        assertEquals(122, nodes["JP 01"]?.delayMs)
        assertNull(nodes["DIRECT"]?.delayMs)
    }

    @Test
    fun parseDelayMapAndSingleDelay_filtersZeroAndInvalidEntries() {
        val map = MihomoApiCodec.parseDelayMap("""{"HK 01": 65, "JP 01": 0, "US 01": 210}""")
        assertEquals(mapOf("HK 01" to 65, "US 01" to 210), map)

        assertEquals(94, MihomoApiCodec.parseSingleDelay("""{"delay": 94}"""))
        assertNull(MihomoApiCodec.parseSingleDelay("""{"delay": 0}"""))
        assertNull(MihomoApiCodec.parseSingleDelay("""{"message": "timeout"}"""))
    }

    @Test
    fun parseSubscriptionUserInfo_parsesStandardAndEdgeCases() {
        val info = MihomoApiCodec.parseSubscriptionUserInfo(
            "upload=1073741824; download=2147483648; total=107374182400; expire=1800000000"
        )
        assertNotNull(info)
        assertEquals(1073741824L, info!!.upload)
        assertEquals(2147483648L, info.download)
        assertEquals(3221225472L, info.used)
        assertEquals(107374182400L, info.total)
        assertEquals(107374182400L - 3221225472L, info.remaining)
        assertEquals(1800000000L, info.expireEpochSec)

        // Case-insensitive and partial
        val partial = MihomoApiCodec.parseSubscriptionUserInfo("Upload=100; Download=200; Total=150")
        assertNotNull(partial)
        assertEquals(0L, partial!!.remaining)

        assertNull(MihomoApiCodec.parseSubscriptionUserInfo(""))
        assertNull(MihomoApiCodec.parseSubscriptionUserInfo("invalid-header"))
    }

    @Test
    fun formatBytes_formatsHumanReadableUnits() {
        assertEquals("0 B", MihomoApiCodec.formatBytes(0))
        assertEquals("512 B", MihomoApiCodec.formatBytes(512))
        assertEquals("1.50 KB", MihomoApiCodec.formatBytes(1536))
        assertEquals("12.5 MB", MihomoApiCodec.formatBytes((12.5 * 1024 * 1024).toLong()))
        assertEquals("100 GB", MihomoApiCodec.formatBytes(100L * 1024 * 1024 * 1024))
    }

    @Test
    fun parseStatusJson_handlesSuccessErrorAndNoiseLines() {
        val okJson = """
            some warning line
            {"ok":true,"running":true,"pid":4321,"rulesActive":true,"tunPresent":false,"apiPort":19097,"mode":"rule","activeProfileId":"sub_1","activeProfileName":"主力订阅","coreVersion":"v1.19.36","bypassCount":2}
        """.trimIndent()
        val st = MihomoApiCodec.parseStatusJson(okJson)
        assertTrue(st.ok)
        assertTrue(st.running)
        assertEquals(4321, st.pid)
        assertTrue(st.rulesActive)
        assertFalse(st.tunPresent)
        assertEquals(19097, st.apiPort)
        assertEquals("rule", st.mode)
        assertEquals("主力订阅", st.activeProfileName)
        assertEquals("v1.19.36", st.coreVersion)
        assertEquals(2, st.bypassCount)

        val errJson = """{"ok":false,"error":"TUN_ACTIVE","message":"检测到 Clash Meta VPN (tun0) 仍在运行"}"""
        val err = MihomoApiCodec.parseStatusJson(errJson)
        assertFalse(err.ok)
        assertEquals("TUN_ACTIVE", err.error)
        assertTrue(err.message.contains("tun0"))
    }

    @Test
    fun parseProfilesJson_sortsActiveFirst() {
        val json = """
            {"ok":true,"activeProfileId":"b","profiles":[
              {"id":"a","name":"Alpha","hasUrl":true,"updatedAt":1000,"userinfo":"","sizeBytes":2048,"active":false},
              {"id":"b","name":"Beta 订阅","hasUrl":false,"updatedAt":2000,"userinfo":"total=1024","sizeBytes":4096,"active":true}
            ]}
        """.trimIndent()
        val list = MihomoApiCodec.parseProfilesJson(json)
        assertEquals(2, list.size)
        assertEquals("b", list[0].id)
        assertTrue(list[0].active)
        assertEquals("Beta 订阅", list[0].name)
        assertFalse(list[0].hasUrl)
        assertEquals("a", list[1].id)
        assertTrue(list[1].hasUrl)
    }

    @Test
    fun pickPrimaryNodeLabelAndTileSubtitle_handlesAllModesAndStates() {
        val groups = listOf(
            ProxyGroup("直连分流", "Selector", "DIRECT", listOf("DIRECT", "HK 01"), true),
            ProxyGroup("🚀 节点选择", "Selector", "HK 01", listOf("HK 01", "JP 01"), true),
            ProxyGroup("GLOBAL", "Selector", "JP 01", listOf("HK 01", "JP 01"), true),
        )
        assertEquals("HK 01", MihomoApiCodec.pickPrimaryNodeLabel(groups, "rule"))
        assertEquals("JP 01", MihomoApiCodec.pickPrimaryNodeLabel(groups, "global"))
        assertEquals("直连", MihomoApiCodec.pickPrimaryNodeLabel(groups, "direct"))

        val runningRule = TProxyStatus(true, true, 100, true, false, 19097, "rule", "1", "P", "v1.19.36", 0)
        assertTrue(runningRule.isEffectivelyActive)
        assertEquals("规则 · HK 01", MihomoApiCodec.formatTileSubtitle(runningRule, "HK 01"))
        assertEquals("规则 · 运行中", MihomoApiCodec.formatTileSubtitle(runningRule, ""))

        val runningGlobal = runningRule.copy(mode = "global")
        assertEquals("全局 · 运行中", MihomoApiCodec.formatTileSubtitle(runningGlobal, ""))

        val runningNoRules = runningRule.copy(rulesActive = false)
        assertFalse(runningNoRules.isEffectivelyActive)
        assertEquals("规则未生效 · 点按恢复", MihomoApiCodec.formatTileSubtitle(runningNoRules, "HK 01"))
        assertEquals("规则未生效 · 点按恢复", MihomoApiCodec.formatTileSubtitle(runningNoRules.copy(mode = "direct"), ""))

        val notOk = runningRule.copy(ok = false)
        assertFalse(notOk.isEffectivelyActive)
        assertFalse(TProxyStatus.failure("ROOT_OR_MODULE", "no root").isEffectivelyActive)

        val runningDirect = runningRule.copy(mode = "direct")
        assertTrue(runningDirect.isEffectivelyActive)
        assertEquals("直连模式", MihomoApiCodec.formatTileSubtitle(runningDirect, "直连"))

        val stoppedStaleRules = runningRule.copy(running = false, rulesActive = true, tunPresent = false)
        assertFalse(stoppedStaleRules.isEffectivelyActive)
        assertEquals("规则残留 · 点按修复", MihomoApiCodec.formatTileSubtitle(stoppedStaleRules, ""))
        assertEquals("规则残留 · 点按修复", MihomoApiCodec.formatTileSubtitle(stoppedStaleRules.copy(tunPresent = true), ""))

        val stoppedTun = runningRule.copy(running = false, rulesActive = false, tunPresent = true)
        assertFalse(stoppedTun.isEffectivelyActive)
        assertEquals("需关闭 Clash VPN", MihomoApiCodec.formatTileSubtitle(stoppedTun, ""))

        val stoppedClean = runningRule.copy(running = false, rulesActive = false, tunPresent = false)
        assertFalse(stoppedClean.isEffectivelyActive)
        assertEquals("已关闭", MihomoApiCodec.formatTileSubtitle(stoppedClean, ""))
    }

    @Test
    fun parseRefreshJson_handlesSuccessAndErrorPayloads() {
        val ok = MihomoApiCodec.parseRefreshJson(
            """{"ok":true,"profileId":"sub_1","updatedAt":1760000000000,"userinfo":"upload=1; download=2; total=100; expire=1900000000"}"""
        )
        assertTrue(ok.ok)
        assertEquals("sub_1", ok.profileId)
        assertEquals(1760000000000L, ok.updatedAt)
        assertEquals("upload=1; download=2; total=100; expire=1900000000", ok.userinfo)

        val dlFail = MihomoApiCodec.parseRefreshJson(
            """{"ok":false,"error":"DOWNLOAD_FAILED","message":"订阅下载失败，请检查网络或订阅链接是否有效"}"""
        )
        assertFalse(dlFail.ok)
        assertEquals("DOWNLOAD_FAILED", dlFail.error)
        assertTrue(dlFail.message.contains("订阅下载失败"))
    }
}
