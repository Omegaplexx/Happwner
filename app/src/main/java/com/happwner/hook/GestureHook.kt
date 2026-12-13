package com.happwner.hook

import android.app.Activity
import android.content.Intent
import android.view.MotionEvent
import com.happwner.data.ModuleIds
import com.happwner.data.SettingsProvider
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedHelpers

internal class GestureHook(
	private val modulePackage: String,
	private val guard: HookGuard
) {
	fun install(classLoader: ClassLoader) {
		try {
			XposedHelpers.findAndHookMethod("android.app.Activity", classLoader,
				"dispatchTouchEvent", MotionEvent::class.java, object : XC_MethodHook() {
					override fun beforeHookedMethod(param: MethodHookParam) {
						guard("dispatchTouchEvent") {
							if (!SwitchGesture.isTriggered(param.args[0] as MotionEvent)) return@guard
							val activity = param.thisObject as Activity
							activity.startActivity(Intent(ModuleIds.ACTION_SWITCH_FROM_APP)
								.setClassName(modulePackage, ModuleIds.MAIN_ACTIVITY)
								.putExtra(SettingsProvider.EXTRA_PACKAGE, activity.packageName)
								.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
						}
					}
				})
		} catch (error: Throwable) {
			android.util.Log.e(ModuleIds.LOG_LSP, "Failed to hook dispatchTouchEvent: ${error.message}")
		}
	}
}
