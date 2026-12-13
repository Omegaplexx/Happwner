package com.happwner.hook

import android.util.Log
import com.happwner.data.ModuleIds
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean

internal class HappUnlockHook(
    private val classLoader: ClassLoader,
    private val runtime: HookRuntimeState,
    private val guard: HookGuard
) {
	// Clears Happ's _hideSettings via a behavioural probe, without hardcoding method names.
	fun install(classLoader: ClassLoader) {
		val candidateClasses = arrayOf(
			"su.happ.proxyutility.dto.SubscriptionItem",
			"com.happproxy.dto.SubscriptionItem"
		)
		val clazz = candidateClasses.firstNotNullOfOrNull {
			XposedHelpers.findClassIfExists(it, classLoader)
		} ?: return

		// The three private flags the probe below sets and reads back - a build missing one of
		// them isn't the class this hook is for.
		fun privateField(name: String) = try {
			clazz.getDeclaredField(name).apply { isAccessible = true }
		} catch (_: Throwable) {
			null
		}
		val fHide = privateField("_hideSettings") ?: return
		val fEnc = privateField("encrypted") ?: return
		val fEncUrl = privateField("encryptedUrl") ?: return

		val probed = AtomicBoolean(false)
		val ctorUnhooks = Collections.synchronizedList(mutableListOf<XC_MethodHook.Unhook>())

		val targetMethods = mutableListOf<Method>()
		val activeUnhooks = mutableListOf<XC_MethodHook.Unhook>()
		val patchLock = Any()

		// Force the discovered getter(s) to return false (settings shown)
		val applyPatches = {
			synchronized(patchLock) {
				if (activeUnhooks.isEmpty()) {
					for (method in targetMethods) {
						try {
							activeUnhooks.add(XposedBridge.hookMethod(method,
								XC_MethodReplacement.returnConstant(false)))
						} catch (_: Throwable) {}
					}
				}
			}
		}

		val removePatches = { unhookAll(patchLock, activeUnhooks) }

		// On the first instance: probe for the getter, then hook it per the toggle
		val ctorHook = object : XC_MethodHook() {
			override fun afterHookedMethod(param: MethodHookParam) {
				guard("hookHideSettings/after") {
					if (!runtime.isUnlockHookEnabled) return
					if (!probed.compareAndSet(false, true)) return
					val probe = param.thisObject ?: run { probed.set(false); return }
					try {
						val origHide = fHide.getBoolean(probe)
						val origEnc = fEnc.getBoolean(probe)
						val origEncUrl = fEncUrl.getBoolean(probe)
						try {
							// Probe: find the getter whose truth table depends on the three flags.
							for (method in clazz.declaredMethods) {
								if (method.parameterTypes.isNotEmpty()) continue
								if (method.returnType != Boolean::class.javaPrimitiveType) continue
								if (!Modifier.isPublic(method.modifiers)) continue
								try {
									method.isAccessible = true
									fHide.setBoolean(probe, false)
									fEnc.setBoolean(probe, false)
									fEncUrl.setBoolean(probe, true)
									val firstProbe = method.invoke(probe) as Boolean
									fEncUrl.setBoolean(probe, false)
									val secondProbe = method.invoke(probe) as Boolean
									fHide.setBoolean(probe, true)
									val thirdProbe = method.invoke(probe) as Boolean
									if (firstProbe && !secondProbe && thirdProbe) {
										synchronized(patchLock) { targetMethods.add(method) }
									}
								} catch (_: Throwable) {}
							}
						} finally {
							try { fHide.setBoolean(probe, origHide) } catch (_: Throwable) {}
							try { fEnc.setBoolean(probe, origEnc) } catch (_: Throwable) {}
							try { fEncUrl.setBoolean(probe, origEncUrl) } catch (_: Throwable) {}
						}

						runtime.followUnlockSetting(applyPatches, removePatches)
					} catch (error: Throwable) {
						Log.e(ModuleIds.LOG_LSP, "hookHideSettings probe: ${error.message}")
					} finally {
						synchronized(ctorUnhooks) {
							ctorUnhooks.forEach { try { it.unhook() } catch (_: Throwable) {} }
							ctorUnhooks.clear()
						}
					}
				}
			}
		}

		// Hook every constructor so we can probe the first instance
		for (ctor in clazz.declaredConstructors) {
			try { ctorUnhooks.add(XposedBridge.hookMethod(ctor, ctorHook)) } catch (_: Throwable) {}
		}
	}

	private fun unhookAll(lock: Any, unhooks: MutableList<XC_MethodHook.Unhook>) {
		synchronized(lock) {
			unhooks.forEach { try { it.unhook() } catch (_: Throwable) {} }
			unhooks.clear()
		}
	}

}
