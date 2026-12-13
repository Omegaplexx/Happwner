package com.happwner.hook

import android.os.Handler
import android.os.Looper
import android.util.Log
import android.widget.TextView
import com.happwner.data.ModuleIds
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import java.lang.ref.WeakReference
import java.util.Collections

/** Keeps known HWID labels in supported target apps in sync with the current substitution. */
internal class HwidLabelHook(
	private val currentId: () -> String?,
	private val realId: () -> String?,
	private val spoofActive: () -> Boolean
) {
	private val views = Collections.synchronizedList(
		mutableListOf<Triple<WeakReference<Any>, String, Boolean>>())
	private val marker = "\u0000HWID\u0000"

	fun install(classLoader: ClassLoader, packageName: String) {
		if (packageName != "com.happproxy" && packageName != "su.happ.proxyutility" &&
			packageName != "com.v2raytun.android") return
		val tvClass = XposedHelpers.findClassIfExists("android.widget.TextView", classLoader) ?: return
		try {
			XposedBridge.hookAllMethods(tvClass, "setText", object : de.robv.android.xposed.XC_MethodHook() {
				override fun afterHookedMethod(param: MethodHookParam) {
					try {
						val view = param.thisObject ?: return
						val text = XposedHelpers.callMethod(view, "getText")?.toString() ?: return
						val id = currentId()
						val raw = realId()
						val match = when {
							!id.isNullOrEmpty() && text.contains(id) -> id to false
							!id.isNullOrEmpty() && text.contains(id.uppercase()) -> id.uppercase() to true
							!raw.isNullOrEmpty() && text.contains(raw) -> raw to false
							!raw.isNullOrEmpty() && text.contains(raw.uppercase()) -> raw.uppercase() to true
							else -> null
						} ?: return
						val template = text.replace(match.first, marker)
						synchronized(views) {
							views.removeAll { it.first.get() == null || it.first.get() === view }
							views.add(Triple(WeakReference(view), template, match.second))
						}
					} catch (error: Throwable) {
						Log.w(ModuleIds.LOG_LSP, "HWID label hook failed: ${error.message}")
					}
				}
			})
		} catch (_: Throwable) { }
	}

	fun refresh() {
		val base = (if (spoofActive()) currentId() else realId())?.takeIf { it.isNotEmpty() } ?: return
		val handler = Handler(Looper.getMainLooper())
		synchronized(views) {
			val iterator = views.iterator()
			while (iterator.hasNext()) {
				val view = iterator.next().first.get()
				if (view == null) { iterator.remove(); continue }
				val entry = views.firstOrNull { it.first.get() === view } ?: continue
				val value = if (entry.third) base.uppercase() else base
				handler.post { try { XposedHelpers.callMethod(view, "setText", entry.second.replace(marker, value)) } catch (_: Throwable) { } }
			}
		}
	}
}
