package com.happwner.companion

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.happwner.R
import com.happwner.client.HappanionBridge
import com.happwner.patcher.ApkInstaller
import com.happwner.patcher.LSPortableRunner
import com.happwner.patcher.PatchSession
import com.happwner.patcher.ReleaseDownloader
import com.happwner.patcher.ReleaseSource
import com.happwner.patcher.InstalledApps
import com.happwner.repack.AxmlManifest
import com.happwner.repack.Repackager
import com.happwner.repack.SigningIdentity
import java.io.File
import java.util.zip.ZipFile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// One install of Happanion under another package name, from the download to the installer, kept apart
// from any screen as PatchSession is. The system screens it needs go out as PatchSession's requests.
@SuppressLint("StaticFieldLeak")
object CompanionSession {
	sealed interface Progress {
		class Downloading(val downloaded: Long = 0, val total: Long = 0) : Progress
		object Preparing : Progress
	}

	// How a run ended badly, held until a screen has shown it.
	sealed interface Failure {
		object Download : Failure
		class Prepare(val text: String) : Failure
		class Install(val message: String?) : Failure
	}

	private const val DOWNLOAD_NAME = "companion/downloaded.apk"
	private const val REPACKED_NAME = "repacked.apk"

	// Use the same ABI selection as the bridge, including releases with multiple APKs.
	private val source = ReleaseSource(HappanionBridge.REPO, requireDigest = true, pick = { assets ->
		HappanionBridge.pickApk(assets, Build.SUPPORTED_ABIS.toList())
	})

	private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
	private val busyState = MutableStateFlow(false)
	private val progressState = MutableStateFlow<Progress?>(null)
	private val failureState = MutableStateFlow<Failure?>(null)
	private val requestQueue = Channel<PatchSession.Request>(Channel.UNLIMITED)

	val busy: StateFlow<Boolean> = busyState.asStateFlow()
	val progress: StateFlow<Progress?> = progressState.asStateFlow()
	val failure: StateFlow<Failure?> = failureState.asStateFlow()
	val requests: Flow<PatchSession.Request> = requestQueue.receiveAsFlow()

	// Main thread only.
	private var app: Context? = null
	private var targetPackage: String? = null
	private var repacked: File? = null
	private var job: Job? = null
	@Volatile private var lastProgressMs = 0L
	// What has to go before Happanion can come: every Happanion, whatever its name or key, and an app that has the name.
	private val removals = ArrayDeque<String>()

	fun start(context: Context, packageName: String) {
		if (busyState.value) return
		cleanupCache(context.applicationContext)
		failureState.value = null
		busyState.value = true
		progressState.value = Progress.Downloading()
		val appContext = context.applicationContext
		app = appContext
		targetPackage = packageName
		job = scope.launch {
			lastProgressMs = 0L
			val downloaded = ReleaseDownloader.downloadLatest(appContext, source, DOWNLOAD_NAME) { downloaded, total ->
				val now = android.os.SystemClock.uptimeMillis()
				if (now - lastProgressMs >= 100L) {
					lastProgressMs = now
					progressState.value = Progress.Downloading(downloaded, total)
				}
			} ?: return@launch end(Failure.Download)
			val target = File(downloaded.parentFile, REPACKED_NAME)
			repacked = target
			progressState.value = Progress.Preparing
			val packagesToRemove: List<String> = try {
				withContext(Dispatchers.IO) {
					// Resolve current paths only after Install. Listing apps never opens their APKs.
					val inputs = try {
						val info = appContext.packageManager.getApplicationInfo(packageName, 0)
						(listOf(info.sourceDir) + info.splitSourceDirs.orEmpty()).map(::File)
					} catch (_: PackageManager.NameNotFoundException) {
						emptyList()
					}
					val intentSchemes = inputs.flatMap { readIntentSchemes(it, packageName) }.distinct()
					Repackager.repack(downloaded, packageName, intentSchemes, identity(appContext), target)
					buildList<String> {
						addAll(CompanionApp.installed(appContext))
						if (packageName !in this && LSPortableRunner.isInstalled(appContext, packageName)) add(packageName)
					}
				}
			} catch (e: CancellationException) {
				throw e
			} catch (e: Exception) {
				return@launch end(Failure.Prepare(e.message ?: e.javaClass.simpleName))
			} finally {
				downloaded.delete()
			}
			removals.clear()
			removals.addAll(packagesToRemove)
			progressState.value = null
			proceed()
		}
	}

	private fun readIntentSchemes(apk: File, expectedPackage: String): List<String> = ZipFile(apk).use { zip ->
		val entry = requireNotNull(zip.getEntry("AndroidManifest.xml")) { "No manifest in ${apk.name}" }
		val manifest = zip.getInputStream(entry).use { it.readBytes() }
		require(AxmlManifest.packageName(manifest) == expectedPackage) { "The selected application changed" }
		AxmlManifest.schemes(manifest)
	}

	fun cancel() {
		if (!busyState.value) return
		val runningJob = job
		if (runningJob == null) {
			end(null)
			return
		}
		runningJob.invokeOnCompletion {
			scope.launch {
				if (busyState.value && job === runningJob) end(null)
			}
		}
		runningJob.cancel()
	}

	// Hears the system's uninstall screen close. A package that is still there was not removed, and
	// installing over it would only fail, so the run ends without a word.
	fun uninstalled() {
		val context = app ?: return
		val name = removals.firstOrNull() ?: return
		if (LSPortableRunner.isInstalled(context, name)) return end(null)
		removals.removeFirst()
		proceed()
	}

	private fun proceed() {
		val name = removals.firstOrNull()
		if (name != null) requestQueue.trySend(PatchSession.Request.Uninstall(name)) else install()
	}

	private fun install() {
		val context = app ?: return
		val file = repacked ?: return
		scope.launch {
			try {
				ApkInstaller.install(context, listOf(file), confirm = { requestQueue.trySend(PatchSession.Request.Confirm(it)) }, ::installed)
			} catch (e: CancellationException) {
				throw e
			} catch (e: Exception) {
				end(Failure.Install(e.message))
			}
		}
	}

	private fun installed(outcome: ApkInstaller.Outcome, message: String?) {
		when (outcome) {
			ApkInstaller.Outcome.INSTALLED -> {
				val context = app ?: return end(null)
				val packageName = targetPackage ?: return end(null)
				// Hold the session busy until the confirmed package snapshot reflects the new APK.
				// This avoids briefly showing Install against a stale pre-install snapshot.
				scope.launch {
					try {
						InstalledApps.refreshIfPackageStateDiffers(context, packageName, shouldBeInstalled = true)
					} catch (_: Exception) {
						// The package broadcast can retry a transient PackageManager read failure.
					} finally {
						end(null)
					}
				}
			}
			ApkInstaller.Outcome.CANCELLED -> end(null)
			ApkInstaller.Outcome.FAILED -> end(Failure.Install(message))
		}
	}

	private fun end(failure: Failure?) {
		app?.let(::cleanupCache)
		job = null
		targetPackage = null
		repacked = null
		removals.clear()
		progressState.value = null
		busyState.value = false
		failureState.value = failure
	}

	// The companion APK is temporary. Remove the whole dedicated directory, including stale files
	// left by a killed process or an interrupted download; never touch other cache entries.
	private fun cleanupCache(context: Context) {
		File(context.cacheDir, "companion").deleteRecursively()
	}

	// A rebuilt screen must show an error again until the person dismisses it.
	fun acknowledge(seen: Failure) {
		failureState.compareAndSet(seen, null)
	}

	private fun identity(context: Context) = SigningIdentity.read(
		context.resources.openRawResource(R.raw.signing_key),
		context.resources.openRawResource(R.raw.signing_cert)
	)
}
