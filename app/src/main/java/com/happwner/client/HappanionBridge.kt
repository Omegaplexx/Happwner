package com.happwner.client

import android.os.Build
import com.happwner.patcher.ReleaseAsset

// Management of the optional Happanion app, which forwards intercepted intents to Happwner.
object HappanionBridge {
	private const val GITHUB_OWNER = "Omegaplexx"
	private const val GITHUB_REPO = "Happanion"
	const val REPO = "$GITHUB_OWNER/$GITHUB_REPO"

	private val HAPPANION_APK_ABIS = listOf("arm64-v8a", "armeabi-v7a")

	private fun abiOf(assetName: String): String? {
		val base = if (assetName.endsWith(".apk", ignoreCase = true)) assetName.dropLast(4) else assetName
		return HAPPANION_APK_ABIS.firstOrNull { base.endsWith("-$it", ignoreCase = true) }
	}

	internal fun pickApk(assets: List<ReleaseAsset>, abis: List<String>): ReleaseAsset? {
		val apks = assets.filter { it.name.endsWith(".apk", ignoreCase = true) }
		if (apks.isEmpty()) return null
		for (abi in abis) apks.firstOrNull { abiOf(it.name).equals(abi, ignoreCase = true) }?.let { return it }
		return apks.firstOrNull { abiOf(it.name) == null } ?: apks.first()
	}

}
