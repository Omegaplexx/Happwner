package com.happwner.hook

import android.util.Log
import com.happwner.data.ModuleIds
import java.lang.ref.WeakReference
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList

/** Process-local state shared by the independent hook modules. */
internal class HookRuntimeState {

	@Volatile var cachedId: String? = null
	@Volatile var appIsPatched: Boolean? = null
	@Volatile var isHwidSpoofActive: Boolean = false
	@Volatile var isInterceptEnabled: Boolean = false
	@Volatile var isUnlockHookEnabled: Boolean = false
	@Volatile var isRedirectEnabled: Boolean = false
	@Volatile var realAndroidId: String? = null

	val initializationLock = Any()
	var initialized = false

	private val unlockLock = Any()
	private val unlockObservers = CopyOnWriteArrayList<(Boolean) -> Unit>()
	val v2rayRecyclers = Collections.synchronizedList(mutableListOf<WeakReference<Any>>())

	fun patchedFlag(): Boolean = appIsPatched ?: true

	fun applyUnlockEnabled(enabled: Boolean) {
		val changed: Boolean
		synchronized(unlockLock) {
			changed = isUnlockHookEnabled != enabled
			isUnlockHookEnabled = enabled
		}
		if (changed) unlockObservers.toList().forEach { observer ->
			try { observer(enabled) } catch (error: Throwable) {
				Log.w(ModuleIds.LOG_LSP, "unlock observer failed: ${error.message}")
			}
		}
	}

	/** Registers a toggle-aware operation and applies the current value immediately. */
	fun followUnlockSetting(apply: () -> Unit, remove: () -> Unit) {
		val sync = { if (isUnlockHookEnabled) apply() else remove() }
		unlockObservers += { sync() }
		sync()
	}

	fun addUnlockObserver(observer: (Boolean) -> Unit) {
		unlockObservers += observer
	}
}
