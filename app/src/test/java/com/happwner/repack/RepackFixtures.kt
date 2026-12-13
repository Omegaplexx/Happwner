package com.happwner.repack

import java.io.File

internal object RepackFixtures {

	fun manifest(): ByteArray = javaClass.getResourceAsStream("/companion/AndroidManifest.axml")!!.use { it.readBytes() }

	fun identity() = SigningIdentity.read(
		File("src/main/res/raw/signing_key.pk8").inputStream(),
		File("src/main/res/raw/signing_cert.pem").inputStream()
	)

	// An apk of the shapes that matter: a deflated manifest, stored entries on both alignments, and the
	// signature files of the build it comes from.
	fun entries(): List<ApkEntry> = listOf(
		ApkEntry("AndroidManifest.xml", manifest(), stored = false),
		ApkEntry("classes.dex", ByteArray(3000) { (it % 7).toByte() }, stored = false),
		ApkEntry("resources.arsc", ByteArray(920) { (it * 31).toByte() }, stored = true),
		ApkEntry("lib/arm64-v8a/libcrypto.so", ByteArray(40000) { (it * 17).toByte() }, stored = true),
		ApkEntry("META-INF/MANIFEST.MF", "old".toByteArray(), stored = false),
		ApkEntry("META-INF/CERT.SF", "old".toByteArray(), stored = false),
		ApkEntry("META-INF/CERT.RSA", "old".toByteArray(), stored = false),
		ApkEntry("META-INF/version-control-info.textproto", "kept".toByteArray(), stored = false)
	)

	fun write(entries: List<ApkEntry>, file: File): File {
		val parts = ApkArchive.write(entries)
		return file.apply { writeBytes(parts.contents + parts.directory + parts.end) }
	}
}
