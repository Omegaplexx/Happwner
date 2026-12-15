package com.happwner.repack

import java.io.File

// The companion keeps its code and resources; only its package and accepted schemes change.
// The old signatures go, and the rebuilt, aligned archive is signed again.
object Repackager {

	private const val MANIFEST = "AndroidManifest.xml"
	private val SIGNATURE_FILE =
		Regex("META-INF/(MANIFEST\\.MF|[^/]+\\.(SF|RSA|DSA|EC)|SIG-[^/]+)", RegexOption.IGNORE_CASE)

	fun rename(source: File, packageName: String, identity: SigningIdentity, target: File) {
		repack(source, packageName, emptyList(), identity, target)
	}

	fun repack(source: File, packageName: String, schemes: Collection<String>, identity: SigningIdentity, target: File) {
		val entries = ApkArchive.read(source).filterNot { SIGNATURE_FILE.matches(it.name) }.map { entry ->
			if (entry.name != MANIFEST) return@map entry
			val renamed = AxmlManifest.withSchemes(AxmlManifest.withPackage(entry.data, packageName), schemes)
			check(AxmlManifest.packageName(renamed) == packageName) { "The manifest was not renamed" }
			check(AxmlManifest.schemes(renamed).containsAll(schemes)) { "The intent schemes were not transferred" }
			ApkEntry(entry.name, renamed, entry.stored)
		}
		require(entries.any { it.name == MANIFEST }) { "No $MANIFEST in ${source.name}" }
		val signed = entries + JarSigner.sign(entries, identity)
		target.writeBytes(ApkSignerV2.sign(ApkArchive.write(signed), identity))
	}
}
