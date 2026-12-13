package com.happwner.hook

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.util.Log
import com.happwner.data.ModuleIds
import com.happwner.data.SettingsProvider
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import java.util.concurrent.atomic.AtomicBoolean

/** Installs the framework entry-point hooks used to redirect inbound links. */
internal class IntentRedirectHook(
	private val enabled: () -> Boolean,
	private val guard: (String, () -> Unit) -> Unit
) {
	companion object {
		private val hooked = AtomicBoolean(false)
	}

	fun install() {
		if (!hooked.compareAndSet(false, true)) return
		try {
			val create = object : XC_MethodHook() {
				override fun beforeHookedMethod(param: MethodHookParam) {
					guard("intentRedirect/create") {
						if (!enabled() || param.args[1] != null) return@guard
						val activity = param.args[0] as Activity
						if (IntentRedirect.redirect(activity, activity.intent)) {
							activity.intent = IntentRedirect.neutral()
							activity.finish()
						}
					}
				}
			}
			XposedBridge.hookAllMethods(Instrumentation::class.java, "callActivityOnCreate", create)
			XposedHelpers.findAndHookMethod(Instrumentation::class.java, "callActivityOnNewIntent",
				Activity::class.java, Intent::class.java, object : XC_MethodHook() {
					override fun beforeHookedMethod(param: MethodHookParam) {
						guard("intentRedirect/newIntent") {
							if (!enabled()) return@guard
							if (IntentRedirect.redirect(param.args[0] as Activity, param.args[1] as Intent?)) {
								param.args[1] = IntentRedirect.neutral()
							}
						}
					}
				})
		} catch (error: Throwable) {
			hooked.set(false)
			Log.e(ModuleIds.LOG_LSP, "Failed to hook intent delivery: ${error.message}")
		}
	}
}
