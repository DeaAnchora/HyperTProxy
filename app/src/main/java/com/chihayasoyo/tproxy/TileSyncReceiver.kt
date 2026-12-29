package com.chihayasoyo.tproxy

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class TileSyncReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action == ACTION_SYNC_TILE) {
            TProxyTileService.requestSync(context)
        }
    }

    companion object {
        const val ACTION_SYNC_TILE = "com.chihayasoyo.tproxy.ACTION_SYNC_TILE"
    }
}
