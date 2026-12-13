package com.happwner.hook

import android.content.SharedPreferences
import android.util.Log
import com.happwner.data.ModuleIds
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

internal class IncyHwidHook(
	private val currentId: () -> String?,
	private val spoofActive: () -> Boolean,
	private val captureId: (String) -> Unit,
	private val guard: (String, () -> Unit) -> Unit,
	private val trace: (String) -> Unit
) {
	private val incyHwidHooked = AtomicBoolean(false)
	private val incyHwidCaptured = AtomicBoolean(false)

	// Hooks the framework calls that hand an activity its intent, which run whatever the app does in
	// its own onCreate/onNewIntent. Once per process, however many packages the hook is loaded for.
	// INCY renames its classes on every build, so both hooks find their targets by behaviour.
	// The HWID is computed once and cached in an encrypted SharedPreferences, so both are needed.
	fun install(classLoader: ClassLoader) {
		hookFormula()
		hookCacheRead(classLoader)
	}

	// hwid = upper(sha256("incy_hwid_" + seed)) cut as 8-4-4-4-12; seed = sha256hex(android_id|MANUFACTURER|
	// MODEL|BRAND|DEVICE|PRODUCT|BOARD|HARDWARE). Only 16 digest bytes are used: ours replace them.
	private fun hookFormula() {
		val salt = "incy_hwid_".toByteArray()
		try {
			XposedHelpers.findAndHookMethod(MessageDigest::class.java, "digest", ByteArray::class.java,
				object : XC_MethodHook() {
				override fun afterHookedMethod(param: MethodHookParam) {
					guard("hookIncyFormula/after", capture@{
						val input = param.args[0] as? ByteArray ?: return@capture
						if (input.size < salt.size || !salt.indices.all { input[it] == salt[it] }) return@capture
						val id = currentId()
						if (!spoofActive() || id.isNullOrEmpty()) return@capture
						val hex = id.replace("-", "")
						if (hex.length != 32 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return@capture
						val digest = ByteArray(32)
						for (i in 0 until 16) digest[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
						trace("INCY: formula HWID -> $id")
						param.result = digest
					})
				}
			})
		} catch (error: Throwable) {
			Log.e(ModuleIds.LOG_LSP, "INCY: cannot hook MessageDigest.digest: ${error.message}")
		}
	}

	// The HWID getter reads the cache through SharedPreferences.getString. A UUID-shaped result gives
	// the getter away (the no-arg String method up the stack): its result is replaced from then on.
	private fun hookCacheRead(classLoader: ClassLoader) {
		val hwidShape = Regex("^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$")
		val skip = arrayOf(
			"android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.", "dalvik.", "sun.", "libcore.",
			"com.android.", "de.robv.android.xposed.", "org.lsposed.", ModuleIds.PACKAGE_PREFIX
		)
		val probes = CopyOnWriteArrayList<XC_MethodHook.Unhook>()
		val onCacheRead = object : XC_MethodHook() {
			override fun afterHookedMethod(param: MethodHookParam) {
				guard("hookIncyHwid/after", capture@{
					if (incyHwidHooked.get()) return@capture
					val value = param.result as? String ?: return@capture
					if (!hwidShape.matches(value)) return@capture
					// INCY's full HWID (its cached UUID) - mirror it into the input field once per launch.
					if (incyHwidCaptured.compareAndSet(false, true)) captureId(value)
					val method = Thread.currentThread().stackTrace.asSequence()
						.filter { frame -> skip.none { frame.className.startsWith(it) } }
						.mapNotNull { frame ->
							try {
								Class.forName(frame.className, false, classLoader).declaredMethods
									.firstOrNull { it.name == frame.methodName &&
										it.parameterTypes.isEmpty() && it.returnType == String::class.java }
							} catch (_: Throwable) { null }
						}
					.firstOrNull() ?: return@capture
					if (!incyHwidHooked.compareAndSet(false, true)) return@capture
					XposedBridge.hookMethod(method, object : XC_MethodHook() {
						override fun afterHookedMethod(param: MethodHookParam) {
							guard("hookIncyHwid/after") {
								// Snapshot, for the same reason as the Settings hook above.
								val id = currentId()
								if (spoofActive() && !id.isNullOrEmpty()) {
									trace("INCY: forced HWID -> $id")
									param.result = id
								}
							}
						}
					})
					probes.forEach { try { it.unhook() } catch (_: Throwable) {} }
					Log.d(ModuleIds.LOG_LSP,
						"INCY: HWID hook on ${method.declaringClass.name}.${method.name}")
				})
			}
		}

		// The encrypted wrapper reads through SharedPreferencesImpl.getString, so the first app class
		// above it that implements SharedPreferences is the wrapper: its getString gets the hook above.
		val wrapperHooked = AtomicBoolean(false)
		val findWrapper = object : XC_MethodHook() {
			override fun afterHookedMethod(param: MethodHookParam) {
				guard("hookIncyHwid/wrapper", capture@{
					if (incyHwidHooked.get() || wrapperHooked.get()) return@capture
					val getString = Thread.currentThread().stackTrace.asSequence()
						.filter { frame -> skip.none { frame.className.startsWith(it) } }
						.mapNotNull { frame ->
							try {
								val cls = Class.forName(frame.className, false, classLoader)
								if (!SharedPreferences::class.java.isAssignableFrom(cls)) null
								else cls.getDeclaredMethod("getString", String::class.java, String::class.java)
							} catch (_: Throwable) { null }
						}
						.firstOrNull() ?: return@capture
					if (!wrapperHooked.compareAndSet(false, true)) return@capture
					probes.add(XposedBridge.hookMethod(getString, onCacheRead))
				})
			}
		}

		// SharedPreferencesImpl also covers INCY's plain fallback file; the named class is older builds.
		try {
			probes.add(XposedHelpers.findAndHookMethod("android.app.SharedPreferencesImpl", classLoader,
				"getString", String::class.java, String::class.java, onCacheRead))
			probes.add(XposedHelpers.findAndHookMethod("android.app.SharedPreferencesImpl", classLoader,
				"getString", String::class.java, String::class.java, findWrapper))
			XposedHelpers.findClassIfExists("androidx.security.crypto.EncryptedSharedPreferences", classLoader)?.let {
				probes.add(XposedHelpers.findAndHookMethod(it, "getString",
					String::class.java, String::class.java, onCacheRead))
			}
		} catch (error: Throwable) {
			Log.e(ModuleIds.LOG_LSP, "INCY: cannot hook getString: ${error.message}")
		}
	}


}
