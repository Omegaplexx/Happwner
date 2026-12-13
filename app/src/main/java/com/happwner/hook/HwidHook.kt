package com.happwner.hook

import android.content.ContentResolver
import android.content.Context
import android.database.Cursor
import android.database.CursorWrapper
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import com.happwner.data.ModuleIds
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedHelpers

/** Android framework hooks that read or return ANDROID_ID. */
internal class HwidHook(
	private val guard: (String, () -> Unit) -> Unit,
	private val substitute: (XC_MethodHook.MethodHookParam, String) -> Unit,
	private val cachedId: () -> String?,
	private val spoofActive: () -> Boolean,
	private val captureRealId: (String) -> Unit
) {
	fun installSettingsHooks(classLoader: ClassLoader) {
		val settingsHook = object : XC_MethodHook() {
			override fun afterHookedMethod(param: MethodHookParam) {
				guard("settingsHook/after") { substitute(param, "Settings.getString") }
			}
		}
		arrayOf("Secure", "System", "Global").forEach { cls ->
			try {
				XposedHelpers.findAndHookMethod("android.provider.Settings.$cls", classLoader,
					"getString", ContentResolver::class.java, String::class.java, settingsHook)
				try {
					XposedHelpers.findAndHookMethod("android.provider.Settings.$cls", classLoader,
						"getStringForUser", ContentResolver::class.java, String::class.java,
						Int::class.java, settingsHook)
				} catch (_: Throwable) { }
			} catch (_: Throwable) { }
		}
		try {
			XposedHelpers.findAndHookMethod("android.provider.Settings\$NameValueCache", classLoader,
				"getStringForUser", ContentResolver::class.java, String::class.java, Int::class.java,
				object : XC_MethodHook() {
					override fun afterHookedMethod(param: MethodHookParam) {
						guard("nameValueCache/after") {
							substitute(param, "NameValueCache.getStringForUser")
						}
					}
				})
		} catch (_: Throwable) { }
	}

	fun installProviderQueryHook(classLoader: ClassLoader) {
		val queryHook = object : XC_MethodHook() {
			override fun afterHookedMethod(param: MethodHookParam) {
				guard("providerQuery/after") {
					val uri = param.args.firstOrNull { it is Uri } as? Uri ?: return@guard
					if (!uri.toString().contains("settings")) return@guard
					val cursor = param.result as? Cursor ?: return@guard
					param.result = SettingsCursorWrapper(cursor, cachedId().takeIf { spoofActive() }, captureRealId)
				}
			}
		}
		try {
			val proxyClass = XposedHelpers.findClass("android.content.ContentProviderProxy", classLoader)
			val cancellation = XposedHelpers.findClass("android.os.ICancellationSignal", classLoader)
			val signatures = listOf(
				arrayOf(String::class.java, String::class.java, Uri::class.java, Array<String>::class.java,
					Bundle::class.java, cancellation),
				arrayOf(String::class.java, Uri::class.java, Array<String>::class.java, Bundle::class.java, cancellation),
				arrayOf(String::class.java, Uri::class.java, Array<String>::class.java,
					String::class.java, Array<String>::class.java, String::class.java, cancellation)
			)
			signatures.forEach { signature ->
				try { XposedHelpers.findAndHookMethod(proxyClass, "query", *signature, queryHook) }
				catch (_: Throwable) { }
			}
		} catch (error: Throwable) {
			Log.w(ModuleIds.LOG_LSP, "Failed to hook IContentProvider.query: ${error.message}")
		}
	}

	private class SettingsCursorWrapper(
		cursor: Cursor,
		private val spoofedId: String?,
		private val captureRealId: (String) -> Unit
	) : CursorWrapper(cursor) {
		private val nameIdx by lazy { try { cursor.getColumnIndex("name") } catch (_: Exception) { -1 } }
		private val valueIdx by lazy { try { cursor.getColumnIndex("value") } catch (_: Exception) { -1 } }

		override fun getString(columnIndex: Int): String? {
			val original = super.getString(columnIndex)
			if (columnIndex != valueIdx || nameIdx == -1) return original
			return try {
				if (super.getString(nameIdx) != Settings.Secure.ANDROID_ID) original
				else {
					if (!original.isNullOrEmpty() && original != spoofedId) captureRealId(original)
					spoofedId ?: original
				}
			} catch (_: Exception) { original }
		}

		override fun getType(columnIndex: Int): Int {
			if (columnIndex == valueIdx && nameIdx != -1 && spoofedId != null) {
				try { if (super.getString(nameIdx) == Settings.Secure.ANDROID_ID) return Cursor.FIELD_TYPE_STRING }
				catch (_: Exception) { }
			}
			return super.getType(columnIndex)
		}
	}
}
