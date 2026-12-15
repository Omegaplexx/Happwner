package com.happwner.ui

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.text.Spanned
import android.text.method.LinkMovementMethod
import android.text.style.URLSpan
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.widget.AutoCompleteTextView
import android.widget.ListView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.core.view.allViews
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.RecyclerView
import com.happwner.R
import com.happwner.companion.CompanionApp
import com.happwner.companion.CompanionSession
import com.happwner.data.PrefsManager
import com.happwner.patcher.ApkInstaller
import com.happwner.patcher.InstalledApp
import com.happwner.patcher.InstalledApps
import com.happwner.patcher.PatchSession
import com.happwner.patcher.PatchSource
import com.happwner.ui.UiTestSupport.decor
import com.happwner.ui.UiTestSupport.field
import com.happwner.ui.UiTestSupport.focusWindow
import com.happwner.ui.UiTestSupport.idle
import com.happwner.ui.UiTestSupport.key
import com.happwner.ui.UiTestSupport.settle
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

// The patcher's dialog and the page of installed apps that opens inside it: choosing "Installed",
// picking an app, and Back, which closes the page and not the dialog; then the dialog that offers to
// launch the app once it is installed.
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class PatcherDialogTest {
	private lateinit var controller: ActivityController<MainActivity>
	private lateinit var folder: File
	private val activity: MainActivity get() = controller.get()
	private val settings: Fragment
		get() = activity.supportFragmentManager.findFragmentByTag("settings_fragment")!!

	@Before
	fun setUp() {
		UiTestSupport.pacedFrames()
		PatchSession.reset()
		CompanionSession.failure.value?.let(CompanionSession::acknowledge)
		InstalledApps.invalidate()
		folder = Files.createTempDirectory("apps").toFile()
		val base = File(folder, "base.apk").apply { writeText("apk") }
		val info = PackageInfo().apply {
			packageName = "com.example.alpha"
			versionName = "7.2"
			applicationInfo = ApplicationInfo().apply {
				packageName = "com.example.alpha"
				nonLocalizedLabel = "Alpha"
				sourceDir = base.path
			}
		}
		shadowOf(RuntimeEnvironment.getApplication().packageManager).installPackage(info)
		RuntimeEnvironment.setQualifiers("w393dp-h851dp-port-xxhdpi")
		controller = Robolectric.buildActivity(MainActivity::class.java).setup()
		UiTestSupport.setAnimMode(activity, ANIM_MODE_SOFTWARE)
		idle(100)
		activity.openSettings()
		idle(600)
		assertTrue(settle(8000) { Thread.sleep(5); InstalledApps.cached() != null })
	}

	@After
	fun tearDown() {
		PatchSession.reset()
		if (CompanionSession.busy.value) finishCompanionInstall(ApkInstaller.Outcome.CANCELLED)
		CompanionSession.failure.value?.let(CompanionSession::acknowledge)
		current()?.dismiss()
		controller.pause().stop().destroy()
		idle(100)
		folder.deleteRecursively()
	}

	private fun current(): AlertDialog? = field(settings, "currentDialog")

	private fun patcherPage(): String? = field(settings, "patcherPage")

	private fun openPatcher(): AlertDialog {
		val show = settings.javaClass.getDeclaredMethod("showPatcherDialog", String::class.java)
		show.isAccessible = true
		show.invoke(settings, null as String?)
		idle(400)
		return current()!!
	}

	// The third entry of the target list is the installed apps: after the releases.
	private fun chooseInstalled(dialog: AlertDialog) {
		val target = decor(dialog).findViewById<AutoCompleteTextView>(R.id.inputPatcherTarget)
		target.onItemClickListener.onItemClick(null, null, target.adapter.count - 1, 0)
		assertEquals("patcher_installed_apps", patcherPage())
		idle(600)
	}

	private fun appList(dialog: AlertDialog) =
		decor(dialog).findViewById<RecyclerView>(R.id.listInstalledApps)?.takeIf { it.isShown }

	private fun listFilled(dialog: AlertDialog) = settle(8000) {
		Thread.sleep(5)
		appList(dialog)?.adapter?.itemCount == 1
	}

	@Test
	fun `choosing Installed opens the list inside the dialog, Back closes it and keeps the dialog and the earlier choice, and a tap on an app fills the fields`() {
		val dialog = openPatcher()
		chooseInstalled(dialog)
		assertTrue(listFilled(dialog))
		key(dialog, KeyEvent.KEYCODE_BACK)
		assertTrue(settle { appList(dialog) == null })
		idle(600)
		assertTrue(dialog.isShowing)
		assertNull(patcherPage())
		val target = decor(dialog).findViewById<AutoCompleteTextView>(R.id.inputPatcherTarget)
		assertEquals("Happ (GitHub)", target.text.toString())
		assertTrue(decor(dialog).findViewById<View>(R.id.inputSigBypass).isShown)

		chooseInstalled(dialog)
		assertTrue(listFilled(dialog))
		idle(100)
		appList(dialog)!!.findViewHolderForAdapterPosition(0)!!.itemView.performClick()
		assertTrue(settle { appList(dialog) == null })
		idle(600)
		assertTrue(dialog.isShowing)
		assertNull(patcherPage())
		assertEquals("Alpha", target.text.toString())
		val details = decor(dialog).findViewById<TextView>(R.id.textPatcherPackageName).text.toString()
		assertTrue(details, details.contains("com.example.alpha"))
		val version = decor(dialog).findViewById<TextView>(R.id.textPatcherVersionName).text.toString()
		assertTrue(version, version.contains("7.2"))
	}

	private fun fields(dialog: AlertDialog) = listOf(R.id.inputPatcherTarget, R.id.inputSigBypass)
		.map { decor(dialog).findViewById<DropdownField>(it) }

	// A run's end is held by the session until it has been seen; the screen follows it from there.
	private fun patched(source: PatchSource): AlertDialog? {
		PatchSession.simulate(null, PatchSession.Result.Installed(source))
		idle(400)
		return current()
	}

	private fun installed(packageName: String) = PatchSource.Installed(
		InstalledApp(packageName, "Alpha", "7.2", listOf(File(folder, "base.apk")), 0L)
	)

	@Test
	fun `an installed Happanion locks the field while keeping the application label`() {
		val target = CompanionApp.targets.first()
		val packageInfo = PackageInfo().apply {
			packageName = target.packageName
			applicationInfo = ApplicationInfo().apply {
				packageName = target.packageName
				sourceDir = File(folder, "base.apk").path
				metaData = Bundle().apply { putString("happwner", "happanion") }
			}
		}
		shadowOf(RuntimeEnvironment.getApplication().packageManager).installPackage(packageInfo)
		InstalledApps.invalidate()
		InstalledApps.preload(activity)
		assertTrue(settle(8000) { Thread.sleep(5); InstalledApps.cached()?.any { it.packageName == target.packageName } == true })
		val show = settings.javaClass.getDeclaredMethod("showHappanionDialog")
		show.isAccessible = true
		show.invoke(settings)
		idle(400)
		val dialog = current()!!
		val field = decor(dialog).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage)
		assertTrue(settle(8000) { Thread.sleep(5); !field.isEnabled })
		assertEquals(activity.getString(target.label), field.text.toString())
		assertFalse(field.isEnabled)
		assertFalse(field.isFocusable)
		assertEquals(
			activity.getString(R.string.btn_uninstall),
			dialog.getButton(AlertDialog.BUTTON_NEGATIVE).text.toString()
		)
	}

	private fun openCompanion(): AlertDialog {
		settings.requireView().findViewById<View>(R.id.itemHappanion).performClick()
		idle(400)
		return current()!!
	}

	private fun appsState() = field<MutableStateFlow<InstalledApps.State>>(InstalledApps, "stateFlow")

	private fun beginCompanionInstall(packageName: String? = null) {
		CompanionSession.javaClass.getDeclaredField("app").apply { isAccessible = true }
			.set(CompanionSession, activity.applicationContext)
		field<MutableStateFlow<Boolean>>(CompanionSession, "busyState").value = true
		CompanionSession.javaClass.getDeclaredField("targetPackage").apply { isAccessible = true }
			.set(CompanionSession, packageName)
		idle(100)
	}

	// Deliver the same terminal callback as ApkInstaller, without a network download or an APK install.
	private fun finishCompanionInstall(outcome: ApkInstaller.Outcome) {
		CompanionSession.javaClass.getDeclaredMethod("installed", ApkInstaller.Outcome::class.java, String::class.java)
			.apply { isAccessible = true }.invoke(CompanionSession, outcome, null)
		idle(100)
	}

	private fun packageEvent(action: String, replacing: Boolean = false) {
		InstalledApps.onPackagesChanged(activity, action, replacing)
		idle(100)
	}

	private fun chooseCompanionInstalled(dialog: AlertDialog) {
		val input = decor(dialog).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage)
		// A real dropdown changes its text before it calls the selection listener.
		input.setText(activity.getString(R.string.label_patcher_installed), false)
		input.onItemClickListener.onItemClick(null, null, input.adapter.count - 1, 0)
		idle(600)
	}

	@Test
	fun `companion picker keeps the old choice on Back and saves a picked package through resume and reopen`() {
		val dialog = openCompanion()
		val input = decor(dialog).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage)
		val before = input.text.toString()
		chooseCompanionInstalled(dialog)
		assertTrue(listFilled(dialog))
		key(dialog, KeyEvent.KEYCODE_BACK)
		assertTrue(settle { appList(dialog) == null })
		idle(600)
		assertEquals(before, input.text.toString())

		chooseCompanionInstalled(dialog)
		assertTrue(listFilled(dialog))
		appList(dialog)!!.findViewHolderForAdapterPosition(0)!!.itemView.performClick()
		assertTrue(settle { appList(dialog) == null })
		idle(600)
		assertEquals("Alpha", input.text.toString())
		assertEquals("com.example.alpha", PrefsManager.getSafePrefs(activity).getString(PrefsManager.PREF_COMPANION_PACKAGE, null))
		controller.pause().resume()
		assertEquals("Alpha", input.text.toString())
		val name = settings.javaClass.getDeclaredMethod("companionPackage", android.content.Context::class.java).apply { isAccessible = true }
		assertEquals("com.example.alpha", name.invoke(settings, activity))
		dialog.dismiss()
		idle(100)
		val reopened = openCompanion()
		assertEquals("Alpha", decor(reopened).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage).text.toString())
		chooseCompanionInstalled(reopened)
		assertTrue(listFilled(reopened))
		key(reopened, KeyEvent.KEYCODE_BACK)
		assertTrue(settle { appList(reopened) == null })
		idle(600)
		assertEquals("Alpha", decor(reopened).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage).text.toString())
	}

	@Test
	fun `choosing a built in companion target replaces a previously picked installed app`() {
		val dialog = openCompanion()
		chooseCompanionInstalled(dialog)
		assertTrue(listFilled(dialog))
		appList(dialog)!!.findViewHolderForAdapterPosition(0)!!.itemView.performClick()
		assertTrue(settle { appList(dialog) == null })
		idle(600)
		val input = decor(dialog).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage)
		assertEquals("Alpha", input.text.toString())
		val target = CompanionApp.targets[1]
		input.onItemClickListener.onItemClick(null, null, 1, 0)
		assertEquals(activity.getString(target.label), input.text.toString())
		val prefs = PrefsManager.getSafePrefs(activity)
		assertEquals(target.packageName, prefs.getString(PrefsManager.PREF_COMPANION_PACKAGE, null))
		assertNull(prefs.getString(PrefsManager.PREF_COMPANION_LABEL, null))
		dialog.dismiss()
		idle(100)
		val reopened = openCompanion()
		assertEquals(activity.getString(target.label),
			decor(reopened).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage).text.toString())
	}

	@Test
	fun `opening the companion uses the startup app snapshot`() {
		val first = InstalledApps.preload(activity)
		val snapshot = InstalledApps.cached()
		val dialog = openCompanion()
		assertSame(snapshot, field<List<InstalledApp>?>(settings, "companionApps"))
		assertNull(appList(dialog))
		dialog.dismiss()
		idle(100)
		openCompanion()
		assertSame(first, InstalledApps.preload(activity))
		current()!!.dismiss()
		idle(100)
		openPatcher()
		assertSame(first, InstalledApps.preload(activity))
	}

	@Test
	fun `the companion observes the startup read without starting another one and enables Install when ready`() {
		InstalledApps.invalidate()
		val pending = CompletableDeferred<List<InstalledApp>>()
		InstalledApps.javaClass.getDeclaredField("latest").apply { isAccessible = true }.set(InstalledApps, pending)
		appsState().value = InstalledApps.State(refreshing = true)
		val dialog = openCompanion()
		assertTrue(dialog.isShowing)
		assertFalse(pending.isCompleted)
		assertFalse(dialog.getButton(AlertDialog.BUTTON_NEGATIVE).isEnabled)
		assertSame(pending, InstalledApps.preload(activity))
		pending.complete(emptyList())
		appsState().value = InstalledApps.State(emptyList())
		idle(400)
		assertTrue(dialog.getButton(AlertDialog.BUTTON_NEGATIVE).isEnabled)
		assertSame(dialog, current())
	}

	@Test
	fun `cancelling the system install prompt re-enables Install in the same dialog without invalidating apps`() {
		val snapshot = InstalledApps.cached()
		val read = InstalledApps.preload(activity)
		val dialog = openCompanion()
		val install = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
		assertTrue(install.isEnabled)
		beginCompanionInstall()
		assertFalse(install.isEnabled)
		controller.pause().resume()
		finishCompanionInstall(ApkInstaller.Outcome.CANCELLED)
		assertFalse(CompanionSession.busy.value)
		assertTrue(install.isEnabled)
		assertEquals(activity.getString(R.string.btn_install), install.text.toString())
		assertSame(snapshot, InstalledApps.cached())
		assertSame(read, InstalledApps.preload(activity))
		assertSame(dialog, current())
	}

	@Test
	fun `a refresh keeps the confirmed Uninstall label and a cancelled reinstall adopts only its final snapshot`() {
		val target = CompanionApp.targets.first()
		val snapshot = InstalledApps.cached()!! + InstalledApp(target.packageName, "Happanion", "1.0",
			listOf(File(folder, "base.apk")), 0L, isCompanion = true)
		appsState().value = InstalledApps.State(snapshot)
		val dialog = openCompanion()
		val button = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
		val uninstall = activity.getString(R.string.btn_uninstall)
		assertEquals(uninstall, button.text.toString())
		appsState().value = InstalledApps.State(snapshot, refreshing = true)
		idle(100)
		assertEquals(uninstall, button.text.toString())
		assertFalse(button.isEnabled)
		beginCompanionInstall()
		appsState().value = InstalledApps.State(emptyList())
		idle(100)
		assertEquals("no temporary Install label while replacing", uninstall, button.text.toString())
		assertFalse(button.isEnabled)
		finishCompanionInstall(ApkInstaller.Outcome.CANCELLED)
		assertTrue(button.isEnabled)
		assertEquals(activity.getString(R.string.btn_install), button.text.toString())
		assertSame(dialog, current())
	}

	@Test
	fun `cancelling companion removal re-enables Uninstall without reading apps again`() {
		val target = CompanionApp.targets.first()
		val snapshot = InstalledApps.cached()!! + InstalledApp(target.packageName, "Happanion", "1.0",
			listOf(File(folder, "base.apk")), 0L, isCompanion = true)
		appsState().value = InstalledApps.State(snapshot)
		val read = InstalledApps.preload(activity)
		val dialog = openCompanion()
		val remove = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
		remove.performClick()
		val request = shadowOf(activity).nextStartedActivityForResult
		assertEquals("package:${target.packageName}", request.intent.dataString)
		assertFalse(remove.isEnabled)
		controller.pause()
		shadowOf(activity).receiveResult(request.intent, Activity.RESULT_CANCELED, null)
		controller.resume()
		idle(400)
		assertEquals(activity.getString(R.string.btn_uninstall), remove.text.toString())
		assertTrue(remove.isEnabled)
		assertSame(read, InstalledApps.preload(activity))
		assertSame(dialog, current())
	}

	@Test
	fun `replacement broadcasts skip the temporary removal and refresh only after replacement finishes`() {
		val read = InstalledApps.preload(activity)
		assertTrue(settle(8000) { Thread.sleep(5); !InstalledApps.state.value.refreshing })
		val snapshot = InstalledApps.cached()
		packageEvent(Intent.ACTION_PACKAGE_REMOVED, replacing = true)
		packageEvent(Intent.ACTION_PACKAGE_ADDED, replacing = true)
		assertSame(read, InstalledApps.preload(activity))
		assertSame(snapshot, InstalledApps.cached())
		packageEvent(Intent.ACTION_PACKAGE_REPLACED)
		assertTrue(InstalledApps.preload(activity) !== read)
		assertTrue(settle(8000) { Thread.sleep(5); !InstalledApps.state.value.refreshing })
	}

	@Test
	fun `successful companion installation keeps the action disabled until the installed package is in the snapshot`() {
		val target = CompanionApp.targets.first().packageName
		val dialog = openCompanion()
		val button = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
		beginCompanionInstall(target)
		val info = PackageInfo().apply {
			packageName = target
			applicationInfo = ApplicationInfo().apply {
				packageName = target
				sourceDir = File(folder, "base.apk").path
				metaData = Bundle().apply { putString("happwner", "happanion") }
			}
		}
		shadowOf(activity.packageManager).installPackage(info)
		finishCompanionInstall(ApkInstaller.Outcome.INSTALLED)
		assertTrue(settle(8000) { Thread.sleep(5); !CompanionSession.busy.value })
		assertTrue(InstalledApps.cached()?.any { it.packageName == target && it.isCompanion } == true)
		assertEquals(activity.getString(R.string.btn_uninstall), button.text.toString())
		assertTrue(button.isEnabled)
	}

	@Test
	fun `replacing a selected client with the companion preserves its display name and detects the new marker`() {
		val dialog = openCompanion()
		chooseCompanionInstalled(dialog)
		assertTrue(listFilled(dialog))
		val read = InstalledApps.preload(activity)
		assertTrue(settle(8000) { Thread.sleep(5); !InstalledApps.state.value.refreshing })
		appList(dialog)!!.findViewHolderForAdapterPosition(0)!!.itemView.performClick()
		assertTrue(settle { appList(dialog) == null })
		idle(600)
		org.junit.Assert.assertSame(read, InstalledApps.preload(activity))
		val replacement = PackageInfo().apply {
			packageName = "com.example.alpha"
			applicationInfo = ApplicationInfo().apply {
				packageName = "com.example.alpha"
				sourceDir = File(folder, "base.apk").path
				nonLocalizedLabel = "Happanion"
				metaData = Bundle().apply { putString("happwner", "happanion") }
			}
		}
		shadowOf(activity.packageManager).installPackage(replacement)
		packageEvent(Intent.ACTION_PACKAGE_REPLACED)
		val input = decor(dialog).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage)
		assertTrue(settle(8000) { Thread.sleep(5); !InstalledApps.state.value.refreshing })
		idle(100)
		assertTrue(!input.isEnabled)
		assertEquals("Alpha", input.text.toString())
		assertEquals(activity.getString(R.string.btn_uninstall), dialog.getButton(AlertDialog.BUTTON_NEGATIVE).text.toString())
		dialog.dismiss()
		idle(100)
		val reopened = openCompanion()
		assertEquals("Alpha", decor(reopened).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage).text.toString())
		rebuild()
		assertTrue(settle(8000) { Thread.sleep(5); current()?.isShowing == true })
		idle(400)
		assertEquals("Alpha", decor(current()!!).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage).text.toString())
	}

	@Test
	fun `companion installed under an arbitrary package is detected by metadata and remains removable`() {
		val name = "com.example.replacement"
		val info = PackageInfo().apply {
			packageName = name
			applicationInfo = ApplicationInfo().apply {
				packageName = name
				sourceDir = File(folder, "base.apk").path
				nonLocalizedLabel = "Happanion"
				metaData = Bundle().apply { putString("happwner", "happanion") }
			}
		}
		shadowOf(activity.packageManager).installPackage(info)
		assertTrue(CompanionApp.isCompanion(activity, name))
		assertTrue(name in CompanionApp.installed(activity))
		InstalledApps.invalidate()
		InstalledApps.preload(activity)
		assertTrue(settle(8000) { Thread.sleep(5); InstalledApps.cached()?.any { it.packageName == name } == true })
		PrefsManager.getSafePrefs(activity).edit()
			.putString(PrefsManager.PREF_COMPANION_PACKAGE, name)
			.putString(PrefsManager.PREF_COMPANION_LABEL, "Original client").apply()
		val dialog = openCompanion()
		val input = decor(dialog).findViewById<AutoCompleteTextView>(R.id.inputCompanionPackage)
		assertEquals("Original client", input.text.toString())
		assertFalse(input.isEnabled)
		val remove = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
		assertEquals(activity.getString(R.string.btn_uninstall), remove.text.toString())
		remove.performClick()
		assertEquals("package:$name", shadowOf(activity).nextStartedActivity.dataString)
	}

	@Test
	fun `the new metadata marker is required rather than a forwarder class name`() {
		val name = "com.example.legacy"
		shadowOf(activity.packageManager).installPackage(PackageInfo().apply {
			packageName = name
			applicationInfo = ApplicationInfo().apply { packageName = name }
			activities = arrayOf(android.content.pm.ActivityInfo().apply {
				packageName = name
				this.name = "com.happwner.companion.LinkForwarderActivity"
			})
		})
		assertFalse(CompanionApp.isCompanion(activity, name))
		assertFalse(name in CompanionApp.installed(activity))
		assertFalse(CompanionApp.isCompanion(activity, "com.example.alpha"))
	}

	@Test
	fun `a launchable app gets a dialog with Details, OK and Launch left to right, and Launch opens it`() {
		val dialog = patched(installed(activity.packageName))!!
		assertEquals("patched", field<String?>(settings, "currentDialogTag"))
		val title = dialog.findViewById<TextView>(androidx.appcompat.R.id.alertTitle)!!.text.toString()
		assertEquals(activity.getString(R.string.dialog_title_patch_installed), title)
		val version = activity.packageManager.getPackageInfo(activity.packageName, 0).versionName ?: "?"
		assertEquals(
			"Alpha $version\n${activity.packageName}",
			dialog.findViewById<TextView>(android.R.id.message)!!.text.toString()
		)
		val details = dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
		val ok = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
		val launch = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
		assertEquals(activity.getString(R.string.btn_details), details.text.toString())
		assertEquals(activity.getString(R.string.btn_ok), ok.text.toString())
		assertEquals(activity.getString(R.string.btn_launch), launch.text.toString())
		val at = IntArray(2)
		details.getLocationInWindow(at)
		val detailsLeft = at[0]
		ok.getLocationInWindow(at)
		val okLeft = at[0]
		launch.getLocationInWindow(at)
		assertTrue("$detailsLeft < $okLeft", detailsLeft < okLeft)
		assertTrue("$okLeft < ${at[0]}", okLeft < at[0])
		launch.performClick()
		idle(600)
		assertEquals(MainActivity::class.java.name, shadowOf(activity).nextStartedActivity.component?.className)
		assertFalse(dialog.isShowing)
	}

	@Test
	fun `an app with no screen gets Details and OK and no Launch, Details opens its system screen, and OK ends the dialog`() {
		val dialog = patched(installed("com.example.alpha"))!!
		assertEquals("patched", field<String?>(settings, "currentDialogTag"))
		assertTrue(dialog.getButton(AlertDialog.BUTTON_NEUTRAL).isShown)
		assertTrue(dialog.getButton(AlertDialog.BUTTON_NEGATIVE).isShown)
		assertFalse(dialog.getButton(AlertDialog.BUTTON_POSITIVE).isShown)
		dialog.getButton(AlertDialog.BUTTON_NEUTRAL).performClick()
		idle(300)
		val opened = shadowOf(activity).nextStartedActivity
		assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, opened.action)
		assertEquals("package:com.example.alpha", opened.dataString)
		assertTrue(dialog.isShowing)
		assertNotNull("not seen yet, so still to be shown", PatchSession.result.value)
		dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
		assertTrue(settle { current() == null })
		assertNull(PatchSession.result.value)
	}

	private fun ended(result: PatchSession.Result): AlertDialog {
		PatchSession.simulate(null, result)
		idle(400)
		return current()!!
	}

	private fun assertErrorDialog(dialog: AlertDialog, text: String, tag: String = "patch_error") {
		assertEquals(tag, field<String?>(settings, "currentDialogTag"))
		assertEquals(
			activity.getString(R.string.dialog_title_error),
			dialog.findViewById<TextView>(androidx.appcompat.R.id.alertTitle)!!.text.toString()
		)
		val message = dialog.findViewById<TextView>(android.R.id.message)!!
		assertEquals(text, message.text.toString())
		// Nothing to press but OK: the text is there to be selected and copied by hand.
		assertTrue(message.isTextSelectable)
		assertFalse(dialog.getButton(AlertDialog.BUTTON_NEGATIVE).isShown)
		assertFalse(dialog.getButton(AlertDialog.BUTTON_NEUTRAL).isShown)
		val ok = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
		assertEquals(activity.getString(R.string.btn_ok), ok.text.toString())
		ok.performClick()
		assertTrue(settle { !dialog.isShowing })
		assertNull("seen, so not shown again", PatchSession.result.value)
	}

	@Test
	fun `a finger on a field or its arrow opens a plain list that stands still, a bare click does not, and choosing sets the field`() {
		val dialog = openPatcher()
		focusWindow(decor(dialog))
		fields(dialog).forEach { dropdown ->
			dropdown.performClick()
			dropdown.showDropDown()
			idle(400)
			assertFalse("no finger, no list", dropdown.isPopupShowing)
			val arrow = (dropdown.parent.parent as DropdownLayout).findViewById<View>(com.google.android.material.R.id.text_input_end_icon)
			listOf(dropdown, arrow).forEach { target ->
				tap(dialog, target)
				assertTrue(target.javaClass.simpleName, dropdown.isPopupShowing)
				val list = openList(dropdown)
				assertEquals(dropdown.adapter.count, list.adapter.count)
				// The platform list of a field like this one is set to stretch, even when all of it shows.
				assertEquals(View.OVER_SCROLL_IF_CONTENT_SCROLLS, list.overScrollMode)
				assertFalse(list.canScrollVertically(1) || list.canScrollVertically(-1))
				dropdown.dismissDropDown()
				idle(400)
				assertFalse(dropdown.isPopupShowing)
			}
		}

		// Choosing in a list sets the field, tells its owner and closes the list.
		val dropdown = fields(dialog)[1]
		var picked = -1
		dropdown.setOnItemClickListener { _, _, position, _ -> picked = position }
		tap(dialog, dropdown)
		val list = openList(dropdown)
		list.performItemClick(list.getChildAt(2), 2, list.adapter.getItemId(2))
		idle(300)
		assertEquals(2, picked)
		assertEquals(dropdown.adapter.getItem(2).toString(), dropdown.text.toString())
		assertFalse(dropdown.isPopupShowing)
	}

	private fun tap(dialog: AlertDialog, target: View) {
		val at = IntArray(2)
		target.getLocationInWindow(at)
		val x = at[0] + target.width / 2f
		val y = at[1] + target.height / 2f
		val down = SystemClock.uptimeMillis()
		decor(dialog).dispatchTouchEvent(MotionEvent.obtain(down, down, MotionEvent.ACTION_DOWN, x, y, 0))
		decor(dialog).dispatchTouchEvent(MotionEvent.obtain(down, down + 50, MotionEvent.ACTION_UP, x, y, 0))
		idle(300)
	}

	// The list a dropdown has open: the popup draws the dropdown's background around it.
	private fun openList(dropdown: DropdownField) = (dropdown.dropDownBackground.callback as View).allViews
		.filterIsInstance<ListView>().first()

	@Test
	fun `the description of LSPortable links to the project and shows no markup`() {
		val info = decor(openPatcher()).findViewById<TextView>(R.id.textPatcherInfo)
		val text = info.text as Spanned
		assertFalse(text.contains("<a"))
		val link = text.getSpans(0, text.length, URLSpan::class.java).single()
		assertEquals("https://github.com/Omegaplexx/LSPortable", link.url)
		assertEquals("LSPortable", text.substring(text.getSpanStart(link), text.getSpanEnd(link)))
		assertTrue(info.movementMethod is LinkMovementMethod)
	}

	@Test
	fun `Happanion in the description is a clickable link to its repository`() {
		val info = decor(openCompanion()).findViewById<TextView>(R.id.textCompanionInfo)
		val text = info.text as Spanned
		val link = text.getSpans(0, text.length, URLSpan::class.java).single()
		assertEquals("Happanion", text.substring(text.getSpanStart(link), text.getSpanEnd(link)))
		assertEquals("https://github.com/Omegaplexx/Happanion", link.url)
		assertTrue(info.movementMethod is LinkMovementMethod)
		link.onClick(info)
		val intent = shadowOf(activity).nextStartedActivity
		assertEquals(Intent.ACTION_VIEW, intent.action)
		assertEquals(link.url, intent.dataString)
	}

	@Test
	fun `a failed patch, download or install is shown as an error dialog with only OK`() {
		assertErrorDialog(ended(PatchSession.Result.PatchFailed("LSPatch said no")), "LSPatch said no")
		assertErrorDialog(
			ended(PatchSession.Result.DownloadFailed("Happ")),
			activity.getString(R.string.msg_patch_download_failed, "Happ")
		)
		assertErrorDialog(
			ended(PatchSession.Result.InstallFailed("boom")),
			activity.getString(R.string.msg_patch_install_failed, "boom")
		)
	}

	// What a change of theme does: the activity and its fragments are destroyed and made anew.
	private fun rebuild() {
		val state = Bundle()
		controller.pause().saveInstanceState(state).stop().destroy()
		controller = Robolectric.buildActivity(MainActivity::class.java).setup(state)
	}

	private fun progressDialog(): AlertDialog? = field(settings, "progressDialog")

	private fun progressText() = progressDialog()!!.findViewById<TextView>(android.R.id.message)!!.text.toString()

	@Test
	fun `a short progress message balances its bottom gap against the title inset`() {
		PatchSession.simulate(PatchSession.Progress.Patching)
		idle(400)
		val dialog = progressDialog()!!
		val message = dialog.findViewById<TextView>(android.R.id.message)!!
		val panel = dialog.findViewById<View>(androidx.appcompat.R.id.contentPanel)!!
		val spacer = dialog.findViewById<View>(androidx.appcompat.R.id.textSpacerNoButtons)!!
		val title = dialog.findViewById<TextView>(androidx.appcompat.R.id.alertTitle)!!
		val card = dialog.card()!!
		val lineBounds = android.graphics.Rect()
		title.layout.getLineBounds(0, lineBounds)
		val messageLine = android.graphics.Rect()
		message.layout.getLineBounds(message.lineCount - 1, messageLine)
		val titleLocation = IntArray(2)
		val cardLocation = IntArray(2)
		val messageLocation = IntArray(2)
		val panelLocation = IntArray(2)
		title.getLocationOnScreen(titleLocation)
		card.getLocationOnScreen(cardLocation)
		message.getLocationOnScreen(messageLocation)
		panel.getLocationOnScreen(panelLocation)
		val titleTopGap = titleLocation[1] + lineBounds.top - cardLocation[1]
		val expectedPanelHeight = messageLocation[1] - panelLocation[1] + messageLine.bottom + titleTopGap
		val gap = (2f * activity.resources.displayMetrics.density + 0.5f).toInt()
		assertEquals(gap, spacer.height)
		assertEquals(expectedPanelHeight, panel.minimumHeight)
		assertEquals("space below the state equals the title's top inset",
			titleTopGap, panelLocation[1] + panel.height - messageLocation[1] - messageLine.bottom)
	}

	private fun companionFailed(failure: CompanionSession.Failure): AlertDialog {
		val end = CompanionSession.javaClass.getDeclaredMethod("end", CompanionSession.Failure::class.java)
		end.isAccessible = true
		end.invoke(CompanionSession, failure)
		idle(400)
		return current()!!
	}

	@Test
	fun `companion download preparation and installation failures use the patcher error dialog`() {
		val failures = listOf(
			CompanionSession.Failure.Download to activity.getString(R.string.msg_patch_download_failed, "Happanion"),
			CompanionSession.Failure.Prepare("Invalid manifest") to "Invalid manifest",
			CompanionSession.Failure.Install("INSTALL_FAILED_INVALID_APK") to
				activity.getString(R.string.msg_patch_install_failed, "INSTALL_FAILED_INVALID_APK"),
			CompanionSession.Failure.Install(null) to activity.getString(R.string.msg_patch_install_failed, "?")
		)
		for ((failure, text) in failures) {
			val dialog = companionFailed(failure)
			assertEquals("companion_error", field<String?>(settings, "currentDialogTag"))
			assertErrorDialog(dialog, text, "companion_error")
			assertNull("the companion error has been seen", CompanionSession.failure.value)
		}
	}

	@Test
	fun `a companion error survives screen recreation until it is dismissed`() {
		val failure = CompanionSession.Failure.Install("INSTALL_FAILED_INVALID_APK")
		val old = companionFailed(failure)
		rebuild()
		idle(1000)
		assertFalse(old.isShowing)
		assertTrue(CompanionSession.failure.value === failure)
		val dialog = current()!!
		assertEquals("companion_error", field<String?>(settings, "currentDialogTag"))
		assertErrorDialog(dialog, activity.getString(R.string.msg_patch_install_failed, failure.message), "companion_error")
		assertNull(CompanionSession.failure.value)
		rebuild()
		idle(1000)
		assertNull("a dismissed error must not reappear", current())
	}

	@Test
	fun `companion install takes over the shared progress dialog without creating a second window`() {
		PatchSession.simulate(PatchSession.Progress.Patching)
		idle(400)
		val dialog = progressDialog()!!
		val showCompanion = settings.javaClass.getDeclaredMethod(
			"showCompanionProgress", CompanionSession.Progress::class.java
		)
		showCompanion.isAccessible = true
		showCompanion.invoke(settings, CompanionSession.Progress.Downloading(1L shl 20, 4L shl 20))
		idle(100)
		assertTrue(dialog.isShowing)
		assertTrue("the same window is reused", progressDialog() === dialog)
		assertEquals(activity.getString(R.string.dialog_title_installing),
			dialog.findViewById<TextView>(androidx.appcompat.R.id.alertTitle)!!.text.toString())
		assertEquals(activity.getString(R.string.status_companion_downloading_progress, "1.0", "4.0", 25),
			dialog.findViewById<TextView>(android.R.id.message)!!.text.toString())
		showCompanion.invoke(settings, CompanionSession.Progress.Preparing)
		idle(100)
		assertEquals(activity.getString(R.string.status_companion_manifest), progressText())
		showCompanion.invoke(settings, null)
		idle(100)
	}

	@Test
	fun `a run shows its progress, and Back on that dialog cancels it`() {
		PatchSession.simulate(PatchSession.Progress.Downloading("Happ", 5L shl 20, 10L shl 20))
		idle(400)
		assertEquals(activity.getString(R.string.status_patch_downloading_progress, "Happ", "5.0", "10.0", 50), progressText())
		PatchSession.simulate(PatchSession.Progress.Patching)
		idle(100)
		assertEquals(activity.getString(R.string.status_patch_patching), progressText())
		val dialog = progressDialog()!!
		key(dialog, KeyEvent.KEYCODE_BACK)
		idle(600)
		assertFalse(PatchSession.running)
		assertNull(PatchSession.progress.value)
		assertNull(progressDialog())
		assertFalse(dialog.isShowing)
	}

	@Test
	fun `a screen rebuilt in the middle of a run neither stops it nor loses its dialogs`() {
		PatchSession.simulate(PatchSession.Progress.Downloading("Happ", 1L shl 20, 4L shl 20))
		idle(400)
		rebuild()
		idle(1000)
		assertTrue("the run goes on", PatchSession.running)
		assertEquals(activity.getString(R.string.status_patch_downloading_progress, "Happ", "1.0", "4.0", 25), progressText())
		assertTrue(progressDialog()!!.isShowing)
		// It ends while that screen is up, and the end is shown to the person once.
		PatchSession.simulate(null, PatchSession.Result.PatchFailed("late"))
		idle(600)
		assertNull(progressDialog())
		rebuild()
		idle(1000)
		assertErrorDialog(current()!!, "late")
		rebuild()
		idle(1000)
		assertNull(current())
	}
}
