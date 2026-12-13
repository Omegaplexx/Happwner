package com.happwner.hook

import android.util.Log
import com.happwner.data.ModuleIds

internal class HookGuard {
	inline operator fun invoke(where: String, body: () -> Unit) {
		try {
			body()
		} catch (error: Throwable) {
			Log.w(ModuleIds.LOG_LSP,
				"hook $where failed: ${error.javaClass.simpleName}: ${error.message}")
		}
	}
}
