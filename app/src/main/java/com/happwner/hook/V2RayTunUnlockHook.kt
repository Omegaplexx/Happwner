package com.happwner.hook

import android.os.Handler
import android.os.Looper
import android.util.Log
import com.happwner.data.ModuleIds
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import java.lang.ref.WeakReference
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean

internal class V2RayTunUnlockHook(
    private val classLoader: ClassLoader,
    private val runtime: HookRuntimeState,
    private val guard: HookGuard
) {
	// Unlock v2RayTun: its model classes carry an isEncoded field that hides share/edit UI.
	fun install(classLoader: ClassLoader) {
		val models = findV2RayTunModels(classLoader)
		if (models.isEmpty()) {
			Log.w(ModuleIds.LOG_LSP, "v2RayTun: no model class with an isEncoded field found")
			return
		}
		models.forEach { hookV2RayTunEncodedFlag(it) }
		collectV2RayRecyclers(classLoader)
		// Added once, after the getter hook - re-binds lists per toggle, not per class.
		val refreshObserver: (Boolean) -> Unit = { _ -> refreshV2RayLists() }
		runtime.addUnlockObserver(refreshObserver)
	}

	// R8 renames the model classes (a, b, ...) but keeps their package and field names, so they are
	// found by asking the package for each short name, not by one fixed name. Older builds kept the
	// real names, which are tried too.
	private fun findV2RayTunModels(classLoader: ClassLoader): List<Class<*>> {
		val names = listOf("ConfigItem", "SubscriptionItem") + ('a'..'z').map { "$it" } + ('A'..'Z').map { "$it" }
		return names.mapNotNull { XposedHelpers.findClassIfExists("com.v2raytun.android.model.$it", classLoader) }
			.filter { clazz ->
				try {
					clazz.declaredFields.any { it.name == "isEncoded" && it.type == Boolean::class.javaPrimitiveType }
				} catch (_: Throwable) { false }
			}
	}

	// Tracks live RecyclerViews so a runtime toggle can re-bind rows - the getter hook alone
	// won't re-bind rows already cached.
	private fun collectV2RayRecyclers(classLoader: ClassLoader) {
		val rvClass = XposedHelpers.findClassIfExists("androidx.recyclerview.widget.RecyclerView",
			classLoader) ?: return
		try {
			XposedBridge.hookAllMethods(rvClass, "setAdapter", object : XC_MethodHook() {
				override fun afterHookedMethod(param: MethodHookParam) {
					guard("collectV2RayRecyclers/after") {
						val recycler = param.thisObject ?: return
						synchronized(runtime.v2rayRecyclers) {
							runtime.v2rayRecyclers.removeAll { it.get() == null || it.get() === recycler }
							runtime.v2rayRecyclers.add(WeakReference(recycler))
						}
					}
				}
			})
		} catch (_: Throwable) {}
	}

	// Re-bind all known RecyclerViews on the UI thread so toggling the hook updates visible rows
	private fun refreshV2RayLists() {
		val handler = Handler(Looper.getMainLooper())
		synchronized(runtime.v2rayRecyclers) {
			val iter = runtime.v2rayRecyclers.iterator()
			while (iter.hasNext()) {
				val recycler = iter.next().get()
				if (recycler == null) { iter.remove(); continue }
				handler.post {
					try {
						val adapter = XposedHelpers.callMethod(recycler, "getAdapter")
						if (adapter != null) XposedHelpers.callMethod(adapter, "notifyDataSetChanged")
					} catch (_: Throwable) {}
				}
			}
		}
	}

	// The isEncoded field hides edit/share in the UI; its name survives obfuscation, its getter
	// doesn't - this build even exposes it under two different method names - so every no-arg
	// boolean getter that actually tracks the field is found by probing, like hookHideSettings below.
	private fun hookV2RayTunEncodedFlag(clazz: Class<*>) {
		val field = try {
			clazz.getDeclaredField("isEncoded").apply { isAccessible = true }
		} catch (_: Throwable) { return }
		if (field.type != Boolean::class.javaPrimitiveType) return

		val patchLock = Any()
		val targetMethods = mutableListOf<Method>()
		val activeUnhooks = mutableListOf<XC_MethodHook.Unhook>()
		val probed = AtomicBoolean(false)
		val ctorUnhooks = Collections.synchronizedList(mutableListOf<XC_MethodHook.Unhook>())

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

		// On the first instance: toggle the field and keep every getter whose result follows it.
		val ctorHook = object : XC_MethodHook() {
			override fun afterHookedMethod(param: MethodHookParam) {
				guard("hookV2RayTunEncodedFlag/after") {
					if (!probed.compareAndSet(false, true)) return
					val probe = param.thisObject ?: run { probed.set(false); return }
					try {
						val original = field.getBoolean(probe)
						try {
							for (method in clazz.declaredMethods) {
								if (method.parameterTypes.isNotEmpty()) continue
								if (method.returnType != Boolean::class.javaPrimitiveType) continue
								if (!Modifier.isPublic(method.modifiers)) continue
								try {
									method.isAccessible = true
									field.setBoolean(probe, false)
									val whenFalse = method.invoke(probe) as Boolean
									field.setBoolean(probe, true)
									val whenTrue = method.invoke(probe) as Boolean
									if (!whenFalse && whenTrue) {
										synchronized(patchLock) { targetMethods.add(method) }
									}
								} catch (_: Throwable) {}
							}
						} finally {
							try { field.setBoolean(probe, original) } catch (_: Throwable) {}
						}
						runtime.followUnlockSetting(applyPatches, removePatches)
					} catch (error: Throwable) {
						Log.e(ModuleIds.LOG_LSP, "hookV2RayTunEncodedFlag probe: ${error.message}")
					} finally {
						synchronized(ctorUnhooks) {
							ctorUnhooks.forEach { try { it.unhook() } catch (_: Throwable) {} }
							ctorUnhooks.clear()
						}
					}
				}
			}
		}

		for (ctor in clazz.declaredConstructors) {
			try { ctorUnhooks.add(XposedBridge.hookMethod(ctor, ctorHook)) } catch (_: Throwable) {}
		}
	}

	// Undoes every hook in the list under its lock; a hook that fails to come off is left behind.
	private fun unhookAll(lock: Any, unhooks: MutableList<XC_MethodHook.Unhook>) {
		synchronized(lock) {
			for (hook in unhooks) {
				try { hook.unhook() } catch (_: Throwable) {}
			}
			unhooks.clear()
		}
	}


}
