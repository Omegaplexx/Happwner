package com.happwner.hook

import android.content.BroadcastReceiver
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import androidx.core.content.ContextCompat
import com.happwner.data.ModuleIds
import com.happwner.data.PrefsManager
import com.happwner.data.SettingsProvider

internal class ProcessIpc(
    private val runtime: HookRuntimeState,
    private val modulePackage: String,
    private val settingsUri: android.net.Uri,
    private val isAppPatched: (Context) -> Boolean,
    private val onCacheUpdated: () -> Unit
) {
	fun initialize(context: Context) {
		runtime.appIsPatched = isAppPatched(context)
		registerSignalReceiver(context)
		initCacheWithResolver(context.contentResolver)
		val loadedIntent = Intent(ModuleIds.ACTION_MODULE_LOADED).apply {
			setPackage(modulePackage)
			putExtra(SettingsProvider.EXTRA_PACKAGE, context.packageName)
			putExtra(SettingsProvider.EXTRA_PATCHED, runtime.patchedFlag())
		}
		context.sendBroadcast(loadedIntent)
		if (runtime.cachedId == null) context.sendBroadcast(Intent(ModuleIds.ACTION_SETTINGS_REQUEST).setPackage(modulePackage))
	}

	fun ensureCacheInitialized(resolver: ContentResolver?) {
		if (runtime.cachedId == null && resolver != null) {
			synchronized(runtime.initializationLock) {
				if (runtime.cachedId == null) {
					initCacheWithResolver(resolver)
				}
			}
		}
	}

	// Pull settings via the provider call() and cache them in RAM
	private fun initCacheWithResolver(resolver: ContentResolver) {
		try {
			// Anomaly worth seeing: the provider was reached before the flag was resolved.
			if (runtime.appIsPatched == null) Log.w(ModuleIds.LOG_LSP,
				"Provider call before patch detection ran, sending patched=${runtime.patchedFlag()}")
			val extras = Bundle().apply { putBoolean(SettingsProvider.EXTRA_PATCHED, runtime.patchedFlag()) }
			val bundle = resolver.call(settingsUri, SettingsProvider.METHOD_GET_SETTINGS, null, extras)
			if (bundle != null) {
				runtime.cachedId = bundle.getString(PrefsManager.PREF_CUSTOM_HWID)
				runtime.isHwidSpoofActive = bundle.getBoolean(PrefsManager.PREF_USE_CUSTOM_HWID_SUBSTITUTION, false)
				runtime.isInterceptEnabled = bundle.getBoolean(PrefsManager.PREF_INTERCEPT_ENABLED, true)
				runtime.applyUnlockEnabled(bundle.getBoolean(PrefsManager.PREF_HOOK_HAPP_UNLOCK_SETTINGS, false))
				runtime.isRedirectEnabled = bundle.getBoolean(PrefsManager.PREF_REDIRECT_INTENTS, false)
				Log.d(ModuleIds.LOG_LSP, "Cache initialized via Provider: ID=${runtime.cachedId}, " +
					"Spoof=${runtime.isHwidSpoofActive}, Unlock=${runtime.isUnlockHookEnabled}")
				onCacheUpdated()
			}
		} catch (error: Exception) {
			Log.e(ModuleIds.LOG_LSP, "Provider unreachable (Package Visibility issue?): ${error.message}")
		}
	}

	// Listen for SETTINGS_UPDATE and refresh the RAM cache
	private fun registerSignalReceiver(context: Context) {
		val filter = IntentFilter(ModuleIds.ACTION_SETTINGS_UPDATE)
		val receiver = object : BroadcastReceiver() {
			override fun onReceive(context: Context, intent: Intent) {
				// Read the data straight from the Intent (the fast, reliable path for rootless)
				if (intent.hasExtra(PrefsManager.PREF_CUSTOM_HWID)) {
					runtime.cachedId = intent.getStringExtra(PrefsManager.PREF_CUSTOM_HWID)
					runtime.isHwidSpoofActive = intent.getBooleanExtra(
						PrefsManager.PREF_USE_CUSTOM_HWID_SUBSTITUTION, false)
					runtime.isInterceptEnabled = intent.getBooleanExtra(PrefsManager.PREF_INTERCEPT_ENABLED, true)
					runtime.applyUnlockEnabled(intent.getBooleanExtra(
						PrefsManager.PREF_HOOK_HAPP_UNLOCK_SETTINGS, false))
					runtime.isRedirectEnabled = intent.getBooleanExtra(PrefsManager.PREF_REDIRECT_INTENTS, false)
					Log.d(ModuleIds.LOG_LSP, "RAM Cache updated via Broadcast: ID=${runtime.cachedId}, " +
						"Spoof=${runtime.isHwidSpoofActive}, Unlock=${runtime.isUnlockHookEnabled}")
					onCacheUpdated()
				} else {
					initCacheWithResolver(context.contentResolver)
				}
			}
		}
		// Exported: the settings come from Happwner, a different app from the one hooked here.
		ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_EXPORTED)
	}

}
