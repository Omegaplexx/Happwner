package com.happwner.hook

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.database.Cursor
import android.database.CursorWrapper
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log
import android.view.MotionEvent
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import com.happwner.BuildConfig
import com.happwner.data.MODULE_STATUS_CLASS
import com.happwner.data.ModuleIds
import com.happwner.data.PrefsManager
import com.happwner.data.SettingsProvider
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.lang.ref.WeakReference
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.security.MessageDigest
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class MainHook : IXposedHookLoadPackage {

	private val runtime = HookRuntimeState()
	private val guard = HookGuard()

	private val MODULE_PACKAGE = ModuleIds.PACKAGE
	// Built from the authority the provider publishes, so the two can't drift; both const, so no
	// extra class loading inside the hooked app.
	private val SETTINGS_URI = ModuleIds.SETTINGS_URI.toUri()
	private val hwidLabelHook = HwidLabelHook({ runtime.cachedId }, { runtime.realAndroidId }, { runtime.isHwidSpoofActive })
	private val processIpc = ProcessIpc(runtime, MODULE_PACKAGE, SETTINGS_URI, ::isAppPatched) { hwidLabelHook.refresh() }

	companion object {

		// Single worker with a bounded queue for shipping captured URLs to our provider - see
		// saveUrlAsync for why it's bounded.
		private val urlSaveExecutor = ThreadPoolExecutor(
			0, 1, 30L, TimeUnit.SECONDS,
			LinkedBlockingQueue(64)
		).apply { allowCoreThreadTimeOut(true) }


		fun logTrace(message: String) {
			if (!BuildConfig.DEBUG) return
			val stackTrace = Thread.currentThread().stackTrace
				.drop(3)
				.take(8)
				.joinToString(
					"\n") { "  at ${it.className}.${it.methodName}(${it.fileName}:${it.lineNumber})" }
			Log.d(ModuleIds.LOG_LSP, "$message\n$stackTrace")
		}

	}

	// Remembers the real id and announces it when it changes, then hands back the substitute
	// while spoofing is on. "where" names the hook for the trace only.
	private fun substituteAndroidId(param: XC_MethodHook.MethodHookParam, where: String) {
		val name = param.args[1] as? String
		if (name != Settings.Secure.ANDROID_ID) return
		val originalId = param.result as? String
		if (!originalId.isNullOrEmpty()) {
			runtime.realAndroidId = originalId
			if (originalId != runtime.cachedId) sendIdCapturedBroadcast(originalId)
		}
		processIpc.ensureCacheInitialized(param.args[0] as? ContentResolver)
		// Snapshot the volatile - testing and using it are two reads, and another thread rewrites it.
		val id = runtime.cachedId
		if (runtime.isHwidSpoofActive && !id.isNullOrEmpty()) {
			logTrace("Intercepted $where: android_id -> $id")
			param.result = id
		}
	}

	// Both patchers load the app's code from its data dir; a framework leaves it in /data/app.
	// Unknown -> true, so an older hook predating this check never drops out of the list.
	private fun isAppPatched(context: Context): Boolean {
		return try {
			val info = context.applicationInfo ?: return true
			val src = info.sourceDir ?: return true
			val dataDir = info.dataDir
			val result = (!dataDir.isNullOrEmpty() && src.startsWith(dataDir)) ||
				src.startsWith("/data/data/${context.packageName}") ||
				src.startsWith("/data/user/0/${context.packageName}")
			Log.d(ModuleIds.LOG_LSP,
				"${context.packageName}: ${if (result) "patched" else "framework-hooked"} (sourceDir=$src)")
			result
		} catch (throwable: Throwable) {
			Log.w(ModuleIds.LOG_LSP,
				"Patch detection failed for ${context.packageName}, assuming patched", throwable)
			true
		}
	}

	// Xposed entry point: runs inside each loaded app's process
	override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
		// In our own app, just force ModuleStatus.isModuleActive() to true
		if (lpparam.packageName == MODULE_PACKAGE) {
			XposedHelpers.findAndHookMethod(MODULE_STATUS_CLASS, lpparam.classLoader,
				"isModuleActive", object : XC_MethodHook() {
				override fun beforeHookedMethod(param: MethodHookParam) { param.result = true }
			})
			return
		}

		// 1. Early initialisation via ContextWrapper
		XposedHelpers.findAndHookMethod("android.content.ContextWrapper", lpparam.classLoader,
			"attachBaseContext", Context::class.java, object : XC_MethodHook() {
			override fun afterHookedMethod(param: MethodHookParam) {
				guard("handleLoadPackage/after") {
					val context = param.args[0] as Context
					synchronized(runtime.initializationLock) {
						if (!runtime.initialized) {
							processIpc.initialize(context)
							runtime.initialized = true
						}
					}
				}
			}
		})

		val hwidHook = HwidHook({ where, body -> guard(where, body) }, ::substituteAndroidId, { runtime.cachedId },
			{ runtime.isHwidSpoofActive }, ::sendIdCapturedBroadcast)
		hwidHook.installSettingsHooks(lpparam.classLoader)
		hwidHook.installProviderQueryHook(lpparam.classLoader)

		// Capture outgoing http(s) links for history.
		LinkCaptureHook({ runtime.isInterceptEnabled }, ::saveUrlAsync).install(lpparam)

		GestureHook(MODULE_PACKAGE, guard).install(lpparam.classLoader)

		// Links from outside go to the app chooser first.
		IntentRedirectHook({ runtime.isRedirectEnabled }, { where, body -> guard(where, body) }).install()

		// 6. Optional: unlock the hidden Happ settings
		HappUnlockHook(lpparam.classLoader, runtime, guard).install(lpparam.classLoader)

		// 7. Optional: unlock v2RayTun encrypted subscriptions
		if (lpparam.packageName == "com.v2raytun.android") V2RayTunUnlockHook(lpparam.classLoader, runtime, guard).install(lpparam.classLoader)

		// 8. Keep the on-screen HWID label in sync with the spoof without a restart (Happ only)
		hwidLabelHook.install(lpparam.classLoader, lpparam.packageName)

		// 9. INCY: force our HWID in its formula and in its cache read (found by behaviour, survives obfuscation)
		if (lpparam.packageName == "llc.itdev.incy") IncyHwidHook({ runtime.cachedId }, { runtime.isHwidSpoofActive }, ::sendIdCapturedBroadcast, { where, body -> guard(where, body) }, ::logTrace).install(lpparam.classLoader)
	}


	// Tier 1 hooks java.net.URL and Uri.parse - boot classpath, so obfuscation cannot rename them.
	// Tier 2 adds okhttp3 when present, each hook guarded so a missing class skips instead of throwing.

	// Off-thread: fires for every captured link (URL ctor, Uri.parse, OkHttp), so one bounded
	// worker handles it and a full queue just drops the capture.
	private fun saveUrlAsync(url: String, pkg: String) {
		try {
			urlSaveExecutor.execute {
				try {
					val activityThread = XposedHelpers.callStaticMethod(XposedHelpers.findClass(
						"android.app.ActivityThread", null), "currentActivityThread")
					val context = XposedHelpers.callMethod(activityThread, "getApplication") as? Context
					context?.contentResolver?.call(
						SETTINGS_URI,
						SettingsProvider.METHOD_SAVE_URL,
						url,
						Bundle().apply {
							putString(SettingsProvider.EXTRA_PACKAGE, pkg)
							// A missing flag falls back to "patched", putting framework-hooked apps
							// back in the list.
							putBoolean(SettingsProvider.EXTRA_PATCHED, runtime.patchedFlag())
						}
					)
				} catch (_: Exception) {}
			}
		} catch (_: RejectedExecutionException) {
			// The history is a convenience, not worth blocking the host app's thread over.
		}
	}
}

// Tell the app the real android_id we observed (for history/UI)
private fun sendIdCapturedBroadcast(originalId: String) {
	if (originalId.isEmpty()) return
	try {
		val context = (XposedHelpers.callStaticMethod(XposedHelpers.findClass(
			"android.app.ActivityThread", null), "currentActivityThread") as? Any)
			?.let { XposedHelpers.callMethod(it, "getApplication") as? Context }
			?: return

		// ModuleIds, not the class constant: this function sits outside the class, so
		// MODULE_PACKAGE isn't in scope here.
		val intent = Intent(ModuleIds.ACTION_ID_CAPTURED).apply {
			setPackage(ModuleIds.PACKAGE)
			putExtra(SettingsProvider.EXTRA_ORIGINAL_ID, originalId)
		}
		context.sendBroadcast(intent)
	} catch (_: Exception) {}
}
