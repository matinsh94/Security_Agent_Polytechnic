package io.polytechnic.securityagent.termux

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.polytechnic.securityagent.model.TermuxCommandResult
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow

class TermuxResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val bundle = intent.getBundleExtra("result") ?: return
        val requestId = intent.getStringExtra(EXTRA_REQUEST_ID) ?: ""
        val actionLabel = intent.getStringExtra(EXTRA_ACTION_LABEL) ?: "termux_command"
        val res = TermuxCommandResult(
            requestId = requestId,
            actionLabel = actionLabel,
            exitCode = bundle.getInt("exitCode", -1),
            stdout = bundle.getString("stdout", "") ?: "",
            stderr = bundle.getString("stderr", "") ?: "",
            errMsg = bundle.getString("errmsg", "") ?: ""
        )
        _results.tryEmit(res)
    }

    companion object {
        const val EXTRA_REQUEST_ID = "io.polytechnic.securityagent.REQUEST_ID"
        const val EXTRA_ACTION_LABEL = "io.polytechnic.securityagent.ACTION_LABEL"

        private val _results = MutableSharedFlow<TermuxCommandResult>(extraBufferCapacity = 16)
        val results: SharedFlow<TermuxCommandResult> = _results.asSharedFlow()
    }
}
