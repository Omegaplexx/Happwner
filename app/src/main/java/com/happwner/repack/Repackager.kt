package com.happwner.repack

import java.io.File

// An apk under another package name: the manifest names it, the old signatures go, and the whole is
// signed again. Nothing else in it changes.
object Repackager {

	private const val MANIFEST = "AndroidManifest.xml"
	private val SIGNATURE_FILE =
		Regex("META-INF/(MANIFEST\\.MF|[^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)", RegexOption.IGNORE_CASE)

	fun rename(source: File, packageName: String, identity: SigningIdentity, target: File) {
		val entries = ApkArchive.read(source).filterNot { SIGNATURE_FILE.matches(it.name) }.map { entry ->
			if (entry.name != MANIFEST) return@map entry
			val renamed = AxmlManifest.withPackage(entry.data, packageName)
			check(AxmlManifest.packageName(renamed) == packageName) { "The manifest was not renamed" }
			ApkEntry(entry.name, renamed, entry.stored)
		}
		require(entries.any { it.name == MANIFEST }) { "No $MANIFEST in ${source.name}" }
		val signed = entries + JarSigner.sign(entries, identity)
		target.writeBytes(ApkSignerV2.sign(ApkArchive.write(signed), identity))
	}
}
