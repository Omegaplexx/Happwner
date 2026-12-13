package com.happwner.companion

import android.content.Context
import android.content.pm.PackageManager
import androidx.annotation.StringRes
import com.happwner.R
import com.happwner.data.PrefsManager

// A package name Happanion can be installed under, and the name of the app that usually has it.
class CompanionTarget(val packageName: String, @StringRes val label: Int)

// Which of those names have a Happanion on them. A build says so in its manifest, with a value no
// class or package name can change.
object CompanionApp {

	private const val FLAVOR_META = "com.happanion.FLAVOR"
	private const val FLAVOR_REDIRECT = "redirect"

	val targets = listOf(
		CompanionTarget(PrefsManager.HAPP_PKG_PRIMARY, R.string.label_companion_happ_play),
		CompanionTarget(PrefsManager.HAPP_PKG_SECONDARY, R.string.label_companion_happ_github),
		CompanionTarget(PrefsManager.V2RAYTUN_PKG, R.string.label_companion_v2raytun),
		CompanionTarget(PrefsManager.INCY_PKG, R.string.label_companion_incy)
	)

	fun isCompanion(context: Context, packageName: String): Boolean =
		try {
			val app = context.packageManager.getApplicationInfo(packageName, PackageManager.GET_META_DATA)
			app.metaData?.getString(FLAVOR_META) == FLAVOR_REDIRECT
		} catch (_: PackageManager.NameNotFoundException) {
			false
		}

	fun installed(context: Context): List<String> =
		targets.map { it.packageName }.filter { isCompanion(context, it) }
}
