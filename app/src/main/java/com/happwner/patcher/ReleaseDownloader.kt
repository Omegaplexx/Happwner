package com.happwner.patcher

import android.content.Context
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.json.JSONObject

// sha256 is the asset's digest as GitHub reports it (lowercase hex); null for assets that predate it.
data class ReleaseInfo(val versionName: String, val downloadUrl: String, val sha256: String?)

// One downloadable file of a release; sha256 as for ReleaseInfo.
class ReleaseAsset(val name: String, val url: String, val sha256: String?)

// A GitHub repo ("owner/name") and the rule that picks the wanted asset from its latest release.
// With requireDigest, an asset GitHub gives no digest for is not downloaded at all.
class ReleaseSource(
	val repo: String,
	val requireDigest: Boolean = false,
	val pick: (List<ReleaseAsset>) -> ReleaseAsset?,
	val tagPrefix: String? = null
) {
	companion object {
		// The first asset whose name passes.
		fun named(repo: String, matches: (String) -> Boolean) =
			ReleaseSource(repo, pick = { assets -> assets.firstOrNull { matches(it.name) } })

		fun tagged(repo: String, tagPrefix: String, matches: (String) -> Boolean) =
			ReleaseSource(repo, pick = { assets -> assets.firstOrNull { matches(it.name) } }, tagPrefix = tagPrefix)
	}
}

object ReleaseDownloader {

	private const val CONNECT_TIMEOUT_MS = 3_000
	private const val READ_TIMEOUT_MS = 10_000
	private const val ATTEMPTS = 2

	// Returns an open 200 response, or null. Retries only on network errors.
	private fun connect(url: String, accept: String? = null): HttpURLConnection? {
		if (!url.startsWith("https://")) return null
		repeat(ATTEMPTS) {
			val connection = (URL(url).openConnection() as HttpURLConnection).apply {
				connectTimeout = CONNECT_TIMEOUT_MS
				readTimeout = READ_TIMEOUT_MS
				if (accept != null) setRequestProperty("Accept", accept)
			}
			try {
				if (connection.responseCode == 200) return connection
				connection.disconnect()
				return null
			} catch (_: IOException) {
				connection.disconnect()
			}
		}
		return null
	}

	// The latest release (GitHub never serves a prerelease here): version tag and the matching asset's URL.
	fun fetchLatest(source: ReleaseSource): ReleaseInfo? {
		val endpoint = source.tagPrefix?.let {
			"https://api.github.com/repos/${source.repo}/releases?per_page=100"
		} ?: "https://api.github.com/repos/${source.repo}/releases/latest"
		val connection = connect(endpoint, "application/vnd.github+json") ?: return null
		return try {
			val raw = connection.inputStream.bufferedReader().use { it.readText() }
			val json = if (source.tagPrefix == null) JSONObject(raw)
			else {
				val releases = org.json.JSONArray(raw)
				(0 until releases.length()).asSequence()
					.map { releases.optJSONObject(it) }
					.filterNotNull()
					.firstOrNull { it.optString("tag_name").startsWith(source.tagPrefix) }
					?: return null
			}
			val version = json.optString("tag_name")
			val assets = json.optJSONArray("assets") ?: return null
			val listed = (0 until assets.length()).mapNotNull { assets.optJSONObject(it) }.mapNotNull { asset ->
				val url = asset.optString("browser_download_url")
				if (url.isEmpty()) return@mapNotNull null
				val digest = asset.optString("digest")
				val sha256 = digest.takeIf { it.startsWith("sha256:") }?.removePrefix("sha256:")?.lowercase()
				ReleaseAsset(asset.optString("name"), url, sha256)
			}
			source.pick(listed)?.let { ReleaseInfo(version, it.url, it.sha256) }
		} catch (_: Throwable) {
			null
		} finally {
			connection.disconnect()
		}
	}

	suspend fun downloadLatest(
		context: Context,
		source: ReleaseSource,
		fileName: String,
		onProgress: (downloaded: Long, total: Long) -> Unit
	): File? = withContext(Dispatchers.IO) {
		try {
			val release = fetchLatest(source) ?: return@withContext null
			if (source.requireDigest && release.sha256 == null) return@withContext null
			download(context, release.downloadUrl, release.sha256, fileName, onProgress)
		} catch (e: CancellationException) {
			throw e
		} catch (_: Throwable) {
			null
		}
	}

	// Saves url to fileName under the cache dir. Returns null, leaving no partial file, if the
	// transfer fails, ends short of Content-Length or does not match sha256 (when given).
	// Cancellation is checked every chunk.
	private suspend fun download(
		context: Context,
		url: String,
		sha256: String?,
		fileName: String,
		onProgress: (downloaded: Long, total: Long) -> Unit
	): File? {
		val connection = connect(url) ?: return null
		val file = File(context.cacheDir, fileName).apply { parentFile?.mkdirs() }
		var complete = false
		try {
			val total = connection.getHeaderField("Content-Length")?.toLongOrNull() ?: -1L
			connection.inputStream.use { input ->
				file.outputStream().use { output ->
					val buffer = ByteArray(8192)
					val hash = MessageDigest.getInstance("SHA-256")
					var downloaded = 0L
					while (true) {
						currentCoroutineContext().ensureActive()
						val read = input.read(buffer)
						if (read == -1) break
						output.write(buffer, 0, read)
						hash.update(buffer, 0, read)
						downloaded += read
						onProgress(downloaded, total)
					}
					complete = (total <= 0 || downloaded == total) &&
						(sha256 == null || hash.digest().joinToString("") { "%02x".format(it) } == sha256)
				}
			}
			return if (complete) file else null
		} finally {
			connection.disconnect()
			if (!complete) file.delete()
		}
	}
}
