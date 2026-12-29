package com.chihayasoyo.tproxy

import android.content.ComponentName
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class TProxyTileService : TileService() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val worker = Executors.newFixedThreadPool(2)
    private val toggling = AtomicBoolean(false)
    private val stateEpoch = AtomicLong(0L)

    @Volatile
    private var destroyed = false

    override fun onTileAdded() {
        super.onTileAdded()
        refreshAsync()
    }

    override fun onStartListening() {
        super.onStartListening()
        refreshAsync()
    }

    override fun onStopListening() {
        super.onStopListening()
    }

    override fun onDestroy() {
        destroyed = true
        worker.shutdownNow()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (destroyed) return
        if (!toggling.compareAndSet(false, true)) return
        val epoch = stateEpoch.incrementAndGet()

        try {
            qsTile?.let { tile ->
                tile.subtitle = "切换中…"
                tile.updateTile()
            }
        } catch (_: SecurityException) {
        }

        val appCtx = applicationContext
        try {
            worker.execute {
                try {
                    val result = TProxyShellClient.toggle()
                    val finalStatus = if (result.ok) result else TProxyShellClient.status()
                    mainHandler.post {
                        if (destroyed) return@post
                        if (!result.ok) {
                            val msg = result.message.ifBlank { "切换透明代理失败" }
                            Toast.makeText(appCtx, msg, Toast.LENGTH_LONG).show()
                        }
                        if (epoch == stateEpoch.get()) {
                            applyTileState(finalStatus, "")
                        }
                    }
                    if (finalStatus.isEffectivelyActive && !destroyed && epoch == stateEpoch.get()) {
                        val primaryNode = fetchPrimaryNodeSafe(finalStatus)
                        if (primaryNode.isNotBlank()) {
                            mainHandler.post {
                                if (!destroyed && epoch == stateEpoch.get()) {
                                    applyTileState(finalStatus, primaryNode)
                                }
                            }
                        }
                    }
                } finally {
                    toggling.set(false)
                }
            }
        } catch (_: RejectedExecutionException) {
            toggling.set(false)
        }
    }

    private fun refreshAsync() {
        if (destroyed || toggling.get()) return
        val epoch = stateEpoch.incrementAndGet()
        try {
            worker.execute {
                if (destroyed || toggling.get() || epoch != stateEpoch.get()) return@execute
                val st = TProxyShellClient.status()
                mainHandler.post {
                    if (!destroyed && !toggling.get() && epoch == stateEpoch.get()) {
                        applyTileState(st, "")
                    }
                }
                if (!st.isEffectivelyActive || destroyed || toggling.get() || epoch != stateEpoch.get()) {
                    return@execute
                }
                val primaryNode = fetchPrimaryNodeSafe(st)
                if (primaryNode.isNotBlank()) {
                    mainHandler.post {
                        if (!destroyed && !toggling.get() && epoch == stateEpoch.get()) {
                            applyTileState(st, primaryNode)
                        }
                    }
                }
            }
        } catch (_: RejectedExecutionException) {
        }
    }

    private fun fetchPrimaryNodeSafe(status: TProxyStatus): String {
        if (!status.isEffectivelyActive) return ""
        if (status.mode.equals("direct", ignoreCase = true)) return ""
        return try {
            val (groups, _) = MihomoApiClient.fetchProxies()
            MihomoApiCodec.pickPrimaryNodeLabel(groups, status.mode)
        } catch (_: Exception) {
            ""
        }
    }

    private fun applyTileState(status: TProxyStatus, primaryNode: String) {
        val tile = try {
            qsTile
        } catch (_: SecurityException) {
            null
        } ?: return

        tile.label = getString(R.string.tile_label)
        if (!status.ok && status.error == "ROOT_OR_MODULE") {
            tile.state = Tile.STATE_UNAVAILABLE
            tile.subtitle = "等待 Root 授权"
        } else {
            tile.state = if (status.isEffectivelyActive) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            tile.subtitle = MihomoApiCodec.formatTileSubtitle(status, primaryNode)
        }
        try {
            tile.updateTile()
        } catch (_: SecurityException) {
        }
    }

    companion object {
        fun requestSync(context: Context) {
            try {
                val app = context.applicationContext
                requestListeningState(app, ComponentName(app, TProxyTileService::class.java))
            } catch (_: Exception) {
            }
        }
    }
}
