package com.chihayasoyo.tproxy

import android.app.AlertDialog
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.NestedScrollView
import androidx.recyclerview.widget.GridLayoutManager
import androidx.recyclerview.widget.RecyclerView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private lateinit var ui: TProxyStyle
    private val mainHandler = Handler(Looper.getMainLooper())
    private val worker = Executors.newFixedThreadPool(2)

    // State
    private var currentStatus: TProxyStatus = TProxyStatus.failure("LOADING", "加载中")
    private var profiles: List<ProfileItem> = emptyList()
    private var groups: List<ProxyGroup> = emptyList()
    private var nodesByName: MutableMap<String, ProxyNode> = LinkedHashMap()
    private var selectedGroupName: String = ""
    private var isBusyToggle = false
    private var isRefreshingSub = false
    private var isTestingDelay = false

    // Status card views
    private lateinit var statusPill: TextView
    private lateinit var toggleSwitch: HyperSwitch
    private lateinit var statusDetailText: TextView
    private lateinit var modeRuleBtn: Button
    private lateinit var modeGlobalBtn: Button
    private lateinit var modeDirectBtn: Button

    // Subscription card views
    private lateinit var profileBadge: TextView
    private lateinit var profileNameText: TextView
    private lateinit var profileTrafficText: TextView
    private lateinit var profileProgressTrack: View
    private lateinit var profileProgressFill: View
    private lateinit var profileMetaText: TextView
    private lateinit var quickImportRow: LinearLayout
    private lateinit var refreshSubBtn: Button
    private lateinit var switchSubBtn: Button
    private lateinit var bypassBtn: Button

    // Groups & Nodes card views
    private lateinit var testDelayBtn: Button
    private lateinit var groupsStoppedText: TextView
    private lateinit var groupsActiveBox: LinearLayout
    private lateinit var groupTabsContainer: LinearLayout
    private lateinit var groupSummaryText: TextView
    private lateinit var nodesRecycler: RecyclerView
    private lateinit var nodeAdapter: NodeGridAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ui = TProxyStyle(this)
        buildLayout()
    }

    override fun onResume() {
        super.onResume()
        reloadAll(showLoadingToast = false)
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun buildLayout() {
        val root = ui.column()

        // Top Bar
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(ui.dp(18), ui.dp(14), ui.dp(16), ui.dp(8))
        }
        val titleCol = ui.column().apply {
            addView(ui.heading("透明代理", 22))
            val sub = ui.text("KernelSU TPROXY · 无 tun0", 12, ui.secondary)
            ui.stack(this, sub, 3)
        }
        topBar.addView(titleCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        val reloadBtn = ui.button(
            label = "刷新状态",
            fill = ui.card,
            ink = ui.accentText,
            outline = ui.stroke,
            size = 12,
            side = 12,
            heightDp = 36,
        ) { reloadAll(showLoadingToast = true) }
        topBar.addView(reloadBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        root.addView(topBar, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))

        // Main scrollable content
        val content = ui.column().apply {
            setPadding(ui.dp(14), ui.dp(4), ui.dp(14), ui.dp(24))
        }

        buildStatusCard(content)
        buildSubscriptionCard(content)
        buildGroupsCard(content)

        val scrollView = NestedScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            addView(content, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        root.addView(scrollView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        showTProxyContent(root, ui)
    }

    private fun buildStatusCard(parent: LinearLayout) {
        val card = ui.card(parent, gap = 6)

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val leftCol = ui.column()
        leftCol.addView(ui.heading("代理状态", 16))
        statusPill = ui.pill("检测中…", TProxyStyle.Tone.NEUTRAL)
        ui.stack(leftCol, statusPill, 8, LinearLayout.LayoutParams.WRAP_CONTENT)
        headerRow.addView(leftCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

        toggleSwitch = HyperSwitch(ui, false, "透明代理总开关") { targetOn ->
            onToggleProxy(targetOn)
        }
        headerRow.addView(toggleSwitch, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        card.addView(headerRow, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))

        statusDetailText = ui.note("正在读取 KernelSU 模块状态…", 13)
        ui.stack(card, statusDetailText, 10)

        // Mode segmented chips
        val modeRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(4))
            background = ui.shape(ui.inner, 14)
        }
        modeRuleBtn = createModeButton("规则", "rule")
        modeGlobalBtn = createModeButton("全局", "global")
        modeDirectBtn = createModeButton("直连", "direct")
        val lp = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        modeRow.addView(modeRuleBtn, lp)
        modeRow.addView(modeGlobalBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ui.dp(4) })
        modeRow.addView(modeDirectBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ui.dp(4) })
        ui.stack(card, modeRow, 12)
    }

    private fun createModeButton(label: String, modeValue: String): Button {
        return ui.button(label = label, fill = Color.TRANSPARENT, ink = ui.secondary, size = 13, side = 8, heightDp = 38) {
            onSelectMode(modeValue)
        }
    }

    private fun buildSubscriptionCard(parent: LinearLayout) {
        val card = ui.card(parent, gap = 12)

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        headerRow.addView(ui.heading("订阅与分应用", 16), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        profileBadge = ui.pill("未配置", TProxyStyle.Tone.NEUTRAL)
        headerRow.addView(profileBadge, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        card.addView(headerRow, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))

        profileNameText = ui.text("尚未选择订阅", 15, ui.primary, bold = true)
        ui.stack(card, profileNameText, 10)

        profileTrafficText = ui.note("", 12).apply { visibility = View.GONE }
        ui.stack(card, profileTrafficText, 4)

        // Subtle traffic usage bar
        val progressWrapper = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = ui.shape(ui.inner, 6)
            visibility = View.GONE
        }
        profileProgressTrack = progressWrapper
        profileProgressFill = View(this).apply {
            background = ui.shape(ui.accent, 6)
        }
        progressWrapper.addView(profileProgressFill, LinearLayout.LayoutParams(0, ui.dp(6)))
        ui.stack(card, progressWrapper, 6)

        profileMetaText = ui.note("点击「切换订阅」可从 Clash Meta 一键导入或添加新订阅", 12)
        ui.stack(card, profileMetaText, 4)

        // Quick first-time Clash Meta import button when no profile configured
        quickImportRow = ui.column().apply {
            visibility = View.GONE
            val importBtn = ui.button(
                label = "一键从 Clash Meta 导入订阅",
                fill = ui.accentSoft,
                ink = ui.accentText,
                size = 13,
                side = 12,
                heightDp = 42,
            ) { runClashMetaImport() }
            addView(importBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        }
        ui.stack(card, quickImportRow, 10)

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        refreshSubBtn = ui.button(
            label = "刷新订阅",
            fill = ui.accent,
            ink = ui.primaryButtonText,
            size = 13,
            side = 8,
            heightDp = 42,
        ) { onRefreshActiveSubscription() }
        switchSubBtn = ui.button(
            label = "切换订阅",
            fill = ui.inner,
            ink = ui.primary,
            size = 13,
            side = 8,
            heightDp = 42,
        ) { showProfileManagerDialog() }
        bypassBtn = ui.button(
            label = "分应用绕过",
            fill = ui.inner,
            ink = ui.primary,
            size = 13,
            side = 8,
            heightDp = 42,
        ) { showBypassDialog() }

        btnRow.addView(refreshSubBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        btnRow.addView(switchSubBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ui.dp(8) })
        btnRow.addView(bypassBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ui.dp(8) })
        ui.stack(card, btnRow, 12)
    }

    private fun buildGroupsCard(parent: LinearLayout) {
        val card = ui.card(parent, gap = 12)

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        headerRow.addView(ui.heading("代理分组与节点", 16), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        testDelayBtn = ui.button(
            label = "测延迟",
            fill = ui.accentSoft,
            ink = ui.accentText,
            size = 12,
            side = 12,
            heightDp = 34,
        ) { onTestCurrentGroupDelay() }
        headerRow.addView(testDelayBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        card.addView(headerRow, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))

        groupsStoppedText = ui.note("开启透明代理后即可实时切换分组节点与测速", 13).apply {
            gravity = Gravity.CENTER
            setPadding(ui.dp(12), ui.dp(24), ui.dp(12), ui.dp(24))
            background = ui.shape(ui.inner, 14)
        }
        ui.stack(card, groupsStoppedText, 12)

        groupsActiveBox = ui.column().apply { visibility = View.GONE }

        groupTabsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val tabsScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            addView(groupTabsContainer)
        }
        ui.stack(groupsActiveBox, tabsScroll, 12)

        groupSummaryText = ui.note("", 12)
        ui.stack(groupsActiveBox, groupSummaryText, 10)

        nodeAdapter = NodeGridAdapter(
            onClick = { nodeName -> onNodeClick(nodeName) },
            onLongClick = { nodeName -> onSingleNodeDelayTest(nodeName) },
        )
        nodesRecycler = RecyclerView(this).apply {
            layoutManager = GridLayoutManager(this@MainActivity, 2)
            adapter = nodeAdapter
            isNestedScrollingEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        ui.stack(groupsActiveBox, nodesRecycler, 8)
        ui.stack(card, groupsActiveBox, 0)
    }

    // -------------------------------------------------------------------------
    // Data loading & actions
    // -------------------------------------------------------------------------

    private fun reloadAll(showLoadingToast: Boolean) {
        worker.execute {
            val st = TProxyShellClient.status()
            val profs = TProxyShellClient.listProfiles()
            var loadedGroups: List<ProxyGroup> = emptyList()
            var loadedNodes: Map<String, ProxyNode> = emptyMap()
            if (st.running) {
                try {
                    val pair = MihomoApiClient.fetchProxies()
                    loadedGroups = pair.first
                    loadedNodes = pair.second
                } catch (_: Exception) {
                }
            }
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                currentStatus = st
                profiles = profs
                groups = loadedGroups
                nodesByName = LinkedHashMap(loadedNodes)
                renderAll()
                if (showLoadingToast) {
                    toast("状态已更新")
                }
            }
        }
    }

    private fun onToggleProxy(targetOn: Boolean) {
        if (isBusyToggle) return
        isBusyToggle = true
        toggleSwitch.isEnabled = false
        ui.setPill(statusPill, if (targetOn) "正在启动…" else "正在关闭…", TProxyStyle.Tone.ACCENT)

        worker.execute {
            val res = if (targetOn) TProxyShellClient.start() else TProxyShellClient.stop()
            val freshStatus = if (res.ok) res else TProxyShellClient.status()
            var loadedGroups: List<ProxyGroup> = emptyList()
            var loadedNodes: Map<String, ProxyNode> = emptyMap()
            if (freshStatus.running) {
                MihomoApiClient.invalidateSecret()
                try {
                    val pair = MihomoApiClient.fetchProxies()
                    loadedGroups = pair.first
                    loadedNodes = pair.second
                } catch (_: Exception) {
                }
            }
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                isBusyToggle = false
                toggleSwitch.isEnabled = true
                currentStatus = freshStatus
                groups = loadedGroups
                nodesByName = LinkedHashMap(loadedNodes)
                renderAll()
                TProxyTileService.requestSync(this)
                if (!res.ok) {
                    toast(res.message.ifBlank { "操作失败" }, long = true)
                }
            }
        }
    }

    private fun onSelectMode(mode: String) {
        if (currentStatus.mode.equals(mode, ignoreCase = true)) return
        worker.execute {
            val (ok, msg) = TProxyShellClient.setMode(mode)
            val st = TProxyShellClient.status()
            var loadedGroups = groups
            var loadedNodes: Map<String, ProxyNode> = nodesByName
            if (st.running) {
                try {
                    val pair = MihomoApiClient.fetchProxies()
                    loadedGroups = pair.first
                    loadedNodes = pair.second
                } catch (_: Exception) {
                }
            }
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                currentStatus = st
                groups = loadedGroups
                nodesByName = LinkedHashMap(loadedNodes)
                renderAll()
                TProxyTileService.requestSync(this)
                toast(if (ok) "已切换为${MihomoApiCodec.modeLabel(mode)}模式" else msg)
            }
        }
    }

    private fun onRefreshActiveSubscription() {
        if (isRefreshingSub) return
        val active = profiles.firstOrNull { it.active }
        if (active == null) {
            toast("请先导入或添加订阅")
            showProfileManagerDialog()
            return
        }
        if (!active.hasUrl) {
            toast("当前订阅无远程链接，请在「切换订阅」中添加订阅链接")
            return
        }
        refreshSubscriptionById(active.id, active.name)
    }

    private fun refreshSubscriptionById(profileId: String, profileName: String) {
        if (isRefreshingSub) return
        isRefreshingSub = true
        refreshSubBtn.isEnabled = false
        refreshSubBtn.text = "刷新中…"

        val appCtx = applicationContext
        worker.execute {
            val res = TProxyShellClient.refreshProfile(profileId, context = appCtx)
            val st = TProxyShellClient.status()
            val profs = TProxyShellClient.listProfiles()
            var loadedGroups = groups
            var loadedNodes: Map<String, ProxyNode> = nodesByName
            if (st.running) {
                try {
                    val pair = MihomoApiClient.fetchProxies()
                    loadedGroups = pair.first
                    loadedNodes = pair.second
                } catch (_: Exception) {
                }
            }
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                isRefreshingSub = false
                refreshSubBtn.isEnabled = true
                refreshSubBtn.text = "刷新订阅"
                currentStatus = st
                profiles = profs
                groups = loadedGroups
                nodesByName = LinkedHashMap(loadedNodes)
                renderAll()
                TProxyTileService.requestSync(this)
                if (res.ok) {
                    toast("订阅「$profileName」刷新成功")
                } else {
                    toast(res.message.ifBlank { "订阅刷新失败" }, long = true)
                }
            }
        }
    }

    private fun onNodeClick(nodeName: String) {
        val group = activeGroup() ?: return
        if (!group.selectable) {
            onSingleNodeDelayTest(nodeName, autoGroupHint = true)
            return
        }
        if (group.now == nodeName) return

        // Optimistic UI highlight
        groups = groups.map { if (it.name == group.name) it.copy(now = nodeName) else it }
        renderGroupsSection()

        worker.execute {
            val ok = try {
                MihomoApiClient.selectNode(group.name, nodeName)
            } catch (_: Exception) {
                false
            }
            var refreshedGroups = groups
            var refreshedNodes: Map<String, ProxyNode> = nodesByName
            try {
                val pair = MihomoApiClient.fetchProxies()
                refreshedGroups = pair.first
                refreshedNodes = pair.second
            } catch (_: Exception) {
            }
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                groups = refreshedGroups
                nodesByName = LinkedHashMap(refreshedNodes)
                renderGroupsSection()
                if (ok) {
                    TProxyTileService.requestSync(this)
                    toast("已切换：${group.name} → $nodeName")
                } else {
                    toast("切换节点失败，请确认代理正在运行")
                }
            }
        }
    }

    private fun onTestCurrentGroupDelay() {
        val group = activeGroup() ?: return
        if (isTestingDelay || !currentStatus.running) return
        isTestingDelay = true
        testDelayBtn.isEnabled = false
        testDelayBtn.text = "测速中…"

        worker.execute {
            val delays = try {
                MihomoApiClient.testGroupDelay(group.name)
            } catch (_: Exception) {
                emptyMap()
            }
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                isTestingDelay = false
                testDelayBtn.isEnabled = true
                testDelayBtn.text = "测延迟"
                for ((name, ms) in delays) {
                    val prev = nodesByName[name]
                    nodesByName[name] = ProxyNode(name, prev?.type.orEmpty(), ms)
                }
                renderGroupsSection()
                if (delays.isEmpty()) {
                    toast("测速完成，暂无可用响应")
                } else {
                    toast("测速完成：${delays.size} 个节点有响应")
                }
            }
        }
    }

    private fun onSingleNodeDelayTest(nodeName: String, autoGroupHint: Boolean = false) {
        if (!currentStatus.running) return
        worker.execute {
            val delay = try {
                MihomoApiClient.testNodeDelay(nodeName)
            } catch (_: Exception) {
                null
            }
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                val prev = nodesByName[nodeName]
                nodesByName[nodeName] = ProxyNode(nodeName, prev?.type.orEmpty(), delay)
                renderGroupsSection()
                val prefix = if (autoGroupHint) "自动分组不可手选，" else ""
                val msg = if (delay != null) "${prefix}$nodeName：${delay} ms" else "${prefix}$nodeName：测速超时"
                toast(msg)
            }
        }
    }

    // -------------------------------------------------------------------------
    // Dialogs: Profile Manager, Add Subscription, Clash Meta Import, Per-App Bypass
    // -------------------------------------------------------------------------

    private fun showProfileManagerDialog() {
        val container = ui.column(14)

        val listBox = ui.column()
        if (profiles.isEmpty()) {
            val empty = ui.note("当前没有任何订阅。你可以直接从 Clash Meta 导入现有订阅，或手动添加新的订阅链接。", 13).apply {
                setPadding(ui.dp(10), ui.dp(14), ui.dp(10), ui.dp(14))
                background = ui.shape(ui.inner, 12)
            }
            listBox.addView(empty)
        } else {
            for (p in profiles) {
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(ui.dp(12), ui.dp(10), ui.dp(10), ui.dp(10))
                    background = ui.ripple(
                        fill = if (p.active) ui.accentSoft else ui.inner,
                        radius = 14,
                        border = if (p.active) ui.accent else 0,
                    )
                }
                val infoCol = ui.column()
                val title = ui.text(
                    label = (if (p.active) "✓ " else "") + p.name,
                    size = 14,
                    color = if (p.active) ui.accentText else ui.primary,
                    bold = p.active,
                )
                infoCol.addView(title)
                val subParts = ArrayList<String>()
                subParts.add(if (p.hasUrl) "远程订阅" else "本地配置")
                if (p.sizeBytes > 0) subParts.add(MihomoApiCodec.formatBytes(p.sizeBytes))
                if (p.updatedAt > 0) subParts.add(formatTimestamp(p.updatedAt))
                ui.stack(infoCol, ui.text(subParts.joinToString(" · "), 11, ui.secondary), 3)
                row.addView(infoCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

                val delBtn = ui.button(
                    label = "删除",
                    fill = ui.errorSoft,
                    ink = ui.errorText,
                    size = 12,
                    side = 10,
                    heightDp = 34,
                ) {}
                row.addView(delBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    marginStart = ui.dp(8)
                })
                ui.stack(listBox, row, 8)
                row.tag = p
                delBtn.tag = p
            }
        }

        val scroll = ScrollView(this).apply {
            addView(listBox)
        }
        container.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            height = minOf(ui.dp(320), resources.displayMetrics.heightPixels / 2)
        })

        val actionsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val importBtn = ui.button("从 Clash Meta 导入", ui.accentSoft, ui.accentText, size = 13, side = 10, heightDp = 42) {}
        val addBtn = ui.button("添加订阅", ui.accent, ui.primaryButtonText, size = 13, side = 10, heightDp = 42) {}
        actionsRow.addView(importBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        actionsRow.addView(addBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ui.dp(8) })
        ui.stack(container, actionsRow, 14)

        val dialog = AlertDialog.Builder(this)
            .setTitle("切换与管理订阅")
            .setView(container)
            .setNegativeButton("关闭", null)
            .create()

        // Wire click handlers with dialog reference
        for (i in 0 until listBox.childCount) {
            val child = listBox.getChildAt(i)
            val p = child.tag as? ProfileItem ?: continue
            child.setOnClickListener {
                dialog.dismiss()
                if (!p.active) {
                    switchProfileAction(p)
                }
            }
            if (child is ViewGroup && child.childCount >= 2) {
                val delView = child.getChildAt(1)
                delView.setOnClickListener {
                    dialog.dismiss()
                    confirmDeleteProfile(p)
                }
            }
        }

        importBtn.setOnClickListener {
            dialog.dismiss()
            runClashMetaImport()
        }
        addBtn.setOnClickListener {
            dialog.dismiss()
            showAddSubscriptionDialog()
        }

        dialog.show()
    }

    private fun switchProfileAction(profile: ProfileItem) {
        worker.execute {
            val (ok, msg) = TProxyShellClient.switchProfile(profile.id)
            val st = TProxyShellClient.status()
            val profs = TProxyShellClient.listProfiles()
            var loadedGroups = groups
            var loadedNodes: Map<String, ProxyNode> = nodesByName
            if (st.running) {
                try {
                    val pair = MihomoApiClient.fetchProxies()
                    loadedGroups = pair.first
                    loadedNodes = pair.second
                } catch (_: Exception) {
                }
            }
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                currentStatus = st
                profiles = profs
                groups = loadedGroups
                nodesByName = LinkedHashMap(loadedNodes)
                renderAll()
                TProxyTileService.requestSync(this)
                toast(if (ok) "已切换到「${profile.name}」" else msg, long = !ok)
            }
        }
    }

    private fun confirmDeleteProfile(profile: ProfileItem) {
        AlertDialog.Builder(this)
            .setTitle("删除订阅")
            .setMessage("确认删除「${profile.name}」吗？")
            .setPositiveButton("删除") { _, _ ->
                worker.execute {
                    val (ok, msg) = TProxyShellClient.deleteProfile(profile.id)
                    val st = TProxyShellClient.status()
                    val profs = TProxyShellClient.listProfiles()
                    mainHandler.post {
                        if (isFinishing || isDestroyed) return@post
                        currentStatus = st
                        profiles = profs
                        renderAll()
                        toast(if (ok) "已删除「${profile.name}」" else msg, long = !ok)
                    }
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun runClashMetaImport() {
        toast("正在从 Clash Meta 导入订阅…")
        val appCtx = applicationContext
        worker.execute {
            val result = TProxyShellClient.importFromClashMeta(appCtx)
            val st = TProxyShellClient.status()
            val profs = TProxyShellClient.listProfiles()
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                currentStatus = st
                profiles = profs
                renderAll()
                toast(result.message, long = true)
            }
        }
    }

    private fun showAddSubscriptionDialog() {
        val box = ui.column(18)
        val nameInput = EditText(this).apply {
            hint = "订阅名称（如：主力机场）"
            inputType = InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
        }
        val urlInput = EditText(this).apply {
            hint = "订阅链接（https://...）"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
        }
        box.addView(nameInput, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        ui.stack(box, urlInput, 12)

        AlertDialog.Builder(this)
            .setTitle("添加订阅")
            .setView(box)
            .setPositiveButton("保存并拉取") { _, _ ->
                val name = nameInput.text.toString().trim()
                val url = urlInput.text.toString().trim()
                if (url.isEmpty() || (!url.startsWith("http://", true) && !url.startsWith("https://", true))) {
                    toast("请输入有效的 http:// 或 https:// 订阅链接")
                    return@setPositiveButton
                }
                val finalName = name.ifBlank { "订阅 ${SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date())}" }
                val id = "sub_${System.currentTimeMillis()}"
                toast("正在拉取并校验订阅…")
                val appCtx = applicationContext
                worker.execute {
                    val saved = TProxyShellClient.saveProfile(id, finalName, url)
                    if (!saved.first) {
                        mainHandler.post { toast(saved.second, long = true) }
                        return@execute
                    }
                    val refresh = TProxyShellClient.refreshProfile(id, context = appCtx, fallbackUrl = url)
                    if (refresh.ok) {
                        TProxyShellClient.switchProfile(id)
                    }
                    val st = TProxyShellClient.status()
                    val profs = TProxyShellClient.listProfiles()
                    var loadedGroups = groups
                    var loadedNodes: Map<String, ProxyNode> = nodesByName
                    if (st.running) {
                        try {
                            val pair = MihomoApiClient.fetchProxies()
                            loadedGroups = pair.first
                            loadedNodes = pair.second
                        } catch (_: Exception) {
                        }
                    }
                    mainHandler.post {
                        if (isFinishing || isDestroyed) return@post
                        currentStatus = st
                        profiles = profs
                        groups = loadedGroups
                        nodesByName = LinkedHashMap(loadedNodes)
                        renderAll()
                        TProxyTileService.requestSync(this)
                        if (refresh.ok) {
                            toast("已添加并启用订阅「$finalName」")
                        } else {
                            toast("已保存订阅记录，但拉取失败：${refresh.message}", long = true)
                        }
                    }
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private data class AppRowItem(
        val packageName: String,
        val label: String,
        val isSystem: Boolean,
    )

    private fun showBypassDialog() {
        val box = ui.column(14)
        val searchInput = EditText(this).apply {
            hint = "搜索应用名称或包名…"
            setSingleLine(true)
        }
        val showSysCheck = CheckBox(this).apply {
            text = "显示系统应用"
            isChecked = false
        }
        val loadingBar = ProgressBar(this).apply {
            isIndeterminate = true
        }
        val recycler = RecyclerView(this).apply {
            layoutManager = androidx.recyclerview.widget.LinearLayoutManager(this@MainActivity)
            visibility = View.GONE
        }

        box.addView(searchInput, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        ui.stack(box, showSysCheck, 4)
        ui.stack(box, loadingBar, 12, LinearLayout.LayoutParams.WRAP_CONTENT)
        box.addView(recycler, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, ui.dp(340)))

        val selected = LinkedHashSet<String>()
        var allApps: List<AppRowItem> = emptyList()
        var filteredApps: List<AppRowItem> = emptyList()

        val adapter = object : RecyclerView.Adapter<BypassViewHolder>() {
            override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): BypassViewHolder {
                val row = LinearLayout(parent.context).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(ui.dp(6), ui.dp(8), ui.dp(6), ui.dp(8))
                    layoutParams = RecyclerView.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                    )
                }
                val cb = CheckBox(parent.context)
                val col = ui.column()
                val title = ui.text("", 14, ui.primary, bold = false).apply {
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                }
                val pkg = ui.text("", 11, ui.secondary).apply {
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                }
                col.addView(title)
                ui.stack(col, pkg, 2)
                row.addView(cb)
                row.addView(col, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ui.dp(6) })
                return BypassViewHolder(row, cb, title, pkg)
            }

            override fun getItemCount(): Int = filteredApps.size

            override fun onBindViewHolder(holder: BypassViewHolder, position: Int) {
                val item = filteredApps[position]
                holder.title.text = item.label
                holder.pkg.text = item.packageName
                holder.checkBox.setOnCheckedChangeListener(null)
                holder.checkBox.isChecked = item.packageName in selected
                val toggle: () -> Unit = {
                    if (item.packageName in selected) selected.remove(item.packageName)
                    else selected.add(item.packageName)
                    holder.checkBox.isChecked = item.packageName in selected
                }
                holder.row.setOnClickListener { toggle() }
                holder.checkBox.setOnClickListener { toggle() }
            }
        }
        recycler.adapter = adapter

        fun applyFilter() {
            val query = searchInput.text.toString().trim().lowercase(Locale.ROOT)
            val includeSys = showSysCheck.isChecked
            filteredApps = allApps.filter { app ->
                val vis = includeSys || !app.isSystem || (app.packageName in selected)
                val match = query.isEmpty() ||
                    app.label.lowercase(Locale.ROOT).contains(query) ||
                    app.packageName.lowercase(Locale.ROOT).contains(query)
                vis && match
            }.sortedWith(
                compareByDescending<AppRowItem> { it.packageName in selected }
                    .thenBy { it.label.lowercase(Locale.ROOT) }
            )
            adapter.notifyDataSetChanged()
        }

        searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) { applyFilter() }
        })
        showSysCheck.setOnCheckedChangeListener { _, _ -> applyFilter() }

        val dialog = AlertDialog.Builder(this)
            .setTitle("分应用绕过（直连不走代理）")
            .setView(box)
            .setPositiveButton("保存并应用") { _, _ ->
                val list = selected.toList().sorted()
                worker.execute {
                    val (ok, msg) = TProxyShellClient.setBypassPackages(list)
                    val st = TProxyShellClient.status()
                    mainHandler.post {
                        if (isFinishing || isDestroyed) return@post
                        currentStatus = st
                        renderAll()
                        toast(if (ok) "已保存 ${list.size} 个绕过应用并生效" else msg)
                    }
                }
            }
            .setNegativeButton("取消", null)
            .create()
        dialog.show()

        // Load installed apps & current bypass list off main thread
        worker.execute {
            val currentBypass = TProxyShellClient.getBypassPackages()
            val pm = packageManager
            val installed = pm.getInstalledApplications(0).map { info ->
                val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                val label = try {
                    pm.getApplicationLabel(info).toString()
                } catch (_: Exception) {
                    ""
                }.ifBlank { info.packageName }
                AppRowItem(info.packageName, label, isSys)
            }
            mainHandler.post {
                if (!dialog.isShowing) return@post
                selected.clear()
                selected.addAll(currentBypass)
                allApps = installed
                loadingBar.visibility = View.GONE
                recycler.visibility = View.VISIBLE
                applyFilter()
            }
        }
    }

    private class BypassViewHolder(
        val row: LinearLayout,
        val checkBox: CheckBox,
        val title: TextView,
        val pkg: TextView,
    ) : RecyclerView.ViewHolder(row)

    // -------------------------------------------------------------------------
    // Rendering
    // -------------------------------------------------------------------------

    private fun renderAll() {
        renderStatusSection()
        renderSubscriptionSection()
        renderGroupsSection()
    }

    private fun renderStatusSection() {
        val st = currentStatus
        toggleSwitch.setChecked(st.isEffectivelyActive, animate = true)
        when {
            !st.ok && st.error == "ROOT_OR_MODULE" -> {
                ui.setPill(statusPill, "等待 Root 授权 / 模块未就绪", TProxyStyle.Tone.ERROR)
                statusDetailText.text = st.message
            }
            st.isEffectivelyActive -> {
                ui.setPill(statusPill, "运行中 · 无 tun0", TProxyStyle.Tone.OK)
                val tunDesc = if (st.tunPresent) "检测到 tun0" else "未创建（内核隐身）"
                statusDetailText.text = "Mihomo ${st.coreVersion} · tun0：$tunDesc · 端口 1536"
            }
            st.running && !st.rulesActive -> {
                ui.setPill(statusPill, "规则未生效", TProxyStyle.Tone.WARN)
                statusDetailText.text = "Mihomo ${st.coreVersion} 内核运行中，但 TPROXY 规则未生效，请打开开关恢复"
            }
            !st.running && st.rulesActive -> {
                ui.setPill(statusPill, "规则残留", TProxyStyle.Tone.WARN)
                statusDetailText.text = "Mihomo 内核未运行，但检测到残留 TPROXY 规则，请打开开关修复"
            }
            st.tunPresent -> {
                ui.setPill(statusPill, "需关闭 Clash VPN", TProxyStyle.Tone.WARN)
                statusDetailText.text = "检测到 Clash Meta VPN (tun0) 仍在运行，请先关闭后再开启透明代理"
            }
            else -> {
                ui.setPill(statusPill, "已关闭", TProxyStyle.Tone.NEUTRAL)
                statusDetailText.text = "Mihomo ${st.coreVersion} · tun0：未创建（内核隐身） · 端口 1536"
            }
        }

        styleModeButton(modeRuleBtn, st.mode.equals("rule", ignoreCase = true))
        styleModeButton(modeGlobalBtn, st.mode.equals("global", ignoreCase = true))
        styleModeButton(modeDirectBtn, st.mode.equals("direct", ignoreCase = true))
    }

    private fun styleModeButton(btn: Button, active: Boolean) {
        if (active) {
            btn.background = ui.ripple(ui.card, 11, ui.stroke, ink = ui.accent)
            btn.setTextColor(ui.accentText)
            btn.setTypeface(Typeface.DEFAULT, Typeface.BOLD)
        } else {
            btn.background = ui.ripple(Color.TRANSPARENT, 11, ink = ui.accent)
            btn.setTextColor(ui.secondary)
            btn.setTypeface(Typeface.DEFAULT, Typeface.NORMAL)
        }
    }

    private fun renderSubscriptionSection() {
        val active = profiles.firstOrNull { it.active }
        bypassBtn.text = if (currentStatus.bypassCount > 0) "绕过 (${currentStatus.bypassCount})" else "分应用绕过"

        if (active == null) {
            ui.setPill(profileBadge, "未配置", TProxyStyle.Tone.WARN)
            profileNameText.text = "尚未配置订阅"
            profileTrafficText.visibility = View.GONE
            profileProgressTrack.visibility = View.GONE
            profileMetaText.text = "可直接从 Clash Meta 一键导入，或点「切换订阅」添加新链接"
            quickImportRow.visibility = View.VISIBLE
            refreshSubBtn.isEnabled = false
            return
        }

        quickImportRow.visibility = View.GONE
        refreshSubBtn.isEnabled = !isRefreshingSub && active.hasUrl
        ui.setPill(profileBadge, if (active.hasUrl) "当前订阅" else "本地配置", TProxyStyle.Tone.ACCENT)
        profileNameText.text = active.name

        val info = MihomoApiCodec.parseSubscriptionUserInfo(active.userinfo)
        if (info != null && info.total > 0L) {
            val usedStr = MihomoApiCodec.formatBytes(info.used)
            val totalStr = MihomoApiCodec.formatBytes(info.total)
            val remStr = MihomoApiCodec.formatBytes(info.remaining)
            val expStr = if (info.expireEpochSec > 0L) {
                " · 到期 ${SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(info.expireEpochSec * 1000L))}"
            } else {
                ""
            }
            profileTrafficText.text = "已用 $usedStr / $totalStr · 剩余 $remStr$expStr"
            profileTrafficText.visibility = View.VISIBLE

            val ratio = (info.used.toDouble() / info.total.toDouble()).coerceIn(0.0, 1.0)
            profileProgressTrack.visibility = View.VISIBLE
            profileProgressTrack.post {
                val trackW = profileProgressTrack.width
                if (trackW > 0) {
                    val fillW = (trackW * ratio).toInt().coerceAtLeast(if (ratio > 0) ui.dp(6) else 0)
                    profileProgressFill.layoutParams = LinearLayout.LayoutParams(fillW, ui.dp(6))
                    profileProgressFill.background = ui.shape(
                        when {
                            ratio >= 0.9 -> ui.error
                            ratio >= 0.75 -> ui.warn
                            else -> ui.accent
                        },
                        6,
                    )
                }
            }
        } else {
            profileTrafficText.visibility = View.GONE
            profileProgressTrack.visibility = View.GONE
        }

        val metaParts = ArrayList<String>()
        if (active.updatedAt > 0L) {
            metaParts.add("上次更新：${formatTimestamp(active.updatedAt)}")
        }
        if (active.sizeBytes > 0L) {
            metaParts.add("大小：${MihomoApiCodec.formatBytes(active.sizeBytes)}")
        }
        if (profiles.size > 1) {
            metaParts.add("共 ${profiles.size} 个订阅")
        }
        profileMetaText.text = if (metaParts.isEmpty()) "就绪" else metaParts.joinToString(" · ")
    }

    private fun orderedGroupsForMode(): List<ProxyGroup> {
        if (currentStatus.mode.equals("global", ignoreCase = true)) {
            val global = groups.firstOrNull { it.name == "GLOBAL" }
            if (global != null) {
                return listOf(global) + groups.filter { it.name != "GLOBAL" }
            }
        }
        return groups
    }

    private fun activeGroup(): ProxyGroup? {
        val list = orderedGroupsForMode()
        if (list.isEmpty()) return null
        val matched = list.firstOrNull { it.name == selectedGroupName }
        if (matched != null) return matched
        selectedGroupName = list.first().name
        return list.first()
    }

    private fun renderGroupsSection() {
        val ordered = orderedGroupsForMode()
        if (!currentStatus.running) {
            groupsStoppedText.visibility = View.VISIBLE
            groupsStoppedText.text = "开启透明代理后即可实时切换分组节点与测速"
            groupsActiveBox.visibility = View.GONE
            testDelayBtn.isEnabled = false
            return
        }
        if (ordered.isEmpty()) {
            groupsStoppedText.visibility = View.VISIBLE
            groupsStoppedText.text = "正在加载代理分组，或当前订阅未包含策略组…"
            groupsActiveBox.visibility = View.GONE
            testDelayBtn.isEnabled = false
            return
        }

        groupsStoppedText.visibility = View.GONE
        groupsActiveBox.visibility = View.VISIBLE
        testDelayBtn.isEnabled = !isTestingDelay

        val current = activeGroup() ?: return

        // Rebuild group tab chips
        groupTabsContainer.removeAllViews()
        for ((index, g) in ordered.withIndex()) {
            val isSelected = g.name == current.name
            val tab = ui.column().apply {
                setPadding(ui.dp(12), ui.dp(8), ui.dp(12), ui.dp(8))
                background = ui.ripple(
                    fill = if (isSelected) ui.accentSoft else ui.inner,
                    radius = 14,
                    border = if (isSelected) ui.accent else 0,
                )
                setOnClickListener {
                    selectedGroupName = g.name
                    renderGroupsSection()
                }
            }
            val title = ui.text(g.name, 13, if (isSelected) ui.accentText else ui.primary, bold = isSelected).apply {
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }
            val sub = ui.text(g.now.ifBlank { "--" }, 11, if (isSelected) ui.accentText else ui.secondary).apply {
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }
            tab.addView(title)
            ui.stack(tab, sub, 2)
            groupTabsContainer.addView(
                tab,
                LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    if (index > 0) marginStart = ui.dp(8)
                }
            )
        }

        val typeDesc = MihomoApiCodec.groupTypeLabel(current.type)
        val hint = if (current.selectable) "点选切换 · 长按测速" else "自动策略 · 点击单节点测速"
        groupSummaryText.text = "$typeDesc · 当前：${current.now.ifBlank { "--" }} · ${current.all.size} 个节点（$hint）"

        nodeAdapter.submit(current, nodesByName)
    }

    // -------------------------------------------------------------------------
    // Node Grid Adapter
    // -------------------------------------------------------------------------

    private inner class NodeGridAdapter(
        private val onClick: (String) -> Unit,
        private val onLongClick: (String) -> Unit,
    ) : RecyclerView.Adapter<NodeGridAdapter.NodeVH>() {

        private var group: ProxyGroup? = null
        private var nodeMap: Map<String, ProxyNode> = emptyMap()

        fun submit(newGroup: ProxyGroup, map: Map<String, ProxyNode>) {
            group = newGroup
            nodeMap = map
            notifyDataSetChanged()
        }

        inner class NodeVH(
            val card: LinearLayout,
            val nameText: TextView,
            val typeText: TextView,
            val delayText: TextView,
        ) : RecyclerView.ViewHolder(card)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): NodeVH {
            val card = ui.column().apply {
                setPadding(ui.dp(11), ui.dp(10), ui.dp(11), ui.dp(10))
                layoutParams = RecyclerView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply {
                    val m = ui.dp(4)
                    setMargins(m, m, m, m)
                }
            }
            val nameText = ui.text("", 13, ui.primary, bold = false).apply {
                maxLines = 2
                minLines = 2
                ellipsize = TextUtils.TruncateAt.END
                setLineSpacing(ui.px(2f), 1f)
            }
            val footer = LinearLayout(parent.context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val typeText = ui.text("", 11, ui.muted).apply {
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }
            val delayText = ui.text("--", 11, ui.muted, bold = true).apply {
                gravity = Gravity.END
            }
            footer.addView(typeText, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            footer.addView(delayText, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                marginStart = ui.dp(6)
            })
            card.addView(nameText, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
            ui.stack(card, footer, 8)
            return NodeVH(card, nameText, typeText, delayText)
        }

        override fun getItemCount(): Int = group?.all?.size ?: 0

        override fun onBindViewHolder(holder: NodeVH, position: Int) {
            val g = group ?: return
            val nodeName = g.all[position]
            val node = nodeMap[nodeName]
            val isSelected = g.now == nodeName

            holder.card.background = ui.ripple(
                fill = if (isSelected) ui.accentSoft else ui.inner,
                radius = 14,
                border = if (isSelected) ui.accent else 0,
                width = if (isSelected) 2 else 1,
            )
            holder.nameText.text = if (isSelected) "✓ $nodeName" else nodeName
            holder.nameText.setTextColor(if (isSelected) ui.accentText else ui.primary)
            holder.nameText.setTypeface(Typeface.DEFAULT, if (isSelected) Typeface.BOLD else Typeface.NORMAL)

            holder.typeText.text = node?.type?.ifBlank { "Node" } ?: "Node"

            val delay = node?.delayMs
            if (delay != null && delay > 0) {
                holder.delayText.text = "${delay}ms"
                holder.delayText.setTextColor(
                    when {
                        delay < 150 -> ui.okText
                        delay <= 400 -> ui.warnText
                        else -> ui.errorText
                    }
                )
            } else {
                holder.delayText.text = "--"
                holder.delayText.setTextColor(ui.muted)
            }

            holder.card.setOnClickListener { onClick(nodeName) }
            holder.card.setOnLongClickListener {
                onLongClick(nodeName)
                true
            }
        }
    }

    private fun formatTimestamp(epochMs: Long): String {
        return SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date(epochMs))
    }

    private fun toast(msg: String, long: Boolean = false) {
        Toast.makeText(this, msg, if (long) Toast.LENGTH_LONG else Toast.LENGTH_SHORT).show()
    }
}
