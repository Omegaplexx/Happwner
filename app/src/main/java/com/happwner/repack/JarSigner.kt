package com.happwner.repack

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.Signature
import kotlin.io.encoding.Base64

// The v1 (jar) signature, the only one Android 5 and 6 read: a manifest of every entry's digest, a
// signature file with the digests of the manifest's sections, and the signature over that file.
internal object JarSigner {

	private const val MANIFEST = "META-INF/MANIFEST.MF"
	private const val SIGNATURE_FILE = "META-INF/CERT.SF"
	private const val SIGNATURE_BLOCK = "META-INF/CERT.RSA"
	private const val LINE_END = "\r\n"
	private const val MAX_LINE_BYTES = 72
	private const val DIGEST = "SHA-256"
	private const val SIGNATURE = "SHA256withRSA"
	private const val SIGNED_VERSION = "2"

	private const val OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
	private const val OID_DATA = "1.2.840.113549.1.7.1"
	private const val OID_SHA256 = "2.16.840.1.101.3.4.2.1"
	private const val OID_RSA = "1.2.840.113549.1.1.1"

	// The three files to add to entries, which must not hold a signature of their own.
	fun sign(entries: List<ApkEntry>, identity: SigningIdentity): List<ApkEntry> {
		val sections = entries.associate { it.name to section(it) }
		val manifest = text("Manifest-Version: 1.0", "Created-By: Happwner") + sections.values.joinToString("")
		val signatureFile = text(
			"Signature-Version: 1.0",
			"Created-By: Happwner",
			attribute("$DIGEST-Digest-Manifest", base64(digest(manifest.toByteArray()))),
			"X-Android-APK-Signed: $SIGNED_VERSION"
		) + sections.entries.joinToString("") { (name, section) ->
			text(attribute("Name", name), attribute("$DIGEST-Digest", base64(digest(section.toByteArray()))))
		}
		val signature = Signature.getInstance(SIGNATURE).run {
			initSign(identity.key)
			update(signatureFile.toByteArray())
			sign()
		}
		return listOf(
			ApkEntry(MANIFEST, manifest.toByteArray(), stored = false),
			ApkEntry(SIGNATURE_FILE, signatureFile.toByteArray(), stored = false),
			ApkEntry(SIGNATURE_BLOCK, block(identity, signature), stored = false)
		)
	}

	// A group of lines closed by the empty line that ends a section.
	private fun text(vararg lines: String) = lines.joinToString(LINE_END, postfix = LINE_END + LINE_END)

	private fun section(entry: ApkEntry) =
		text(attribute("Name", entry.name), attribute("$DIGEST-Digest", base64(digest(entry.data))))

	// A line is at most 72 bytes; the rest of a longer one goes on lines that begin with a space.
	private fun attribute(name: String, value: String): String {
		val line = "$name: $value"
		val out = StringBuilder()
		var lineBytes = 0
		var index = 0
		while (index < line.length) {
			val length = Character.charCount(line.codePointAt(index))
			val character = line.substring(index, index + length)
			val width = character.toByteArray().size
			if (lineBytes + width > MAX_LINE_BYTES) {
				out.append(LINE_END).append(' ')
				lineBytes = 1
			}
			out.append(character)
			lineBytes += width
			index += length
		}
		return out.toString()
	}

	private fun digest(bytes: ByteArray) = MessageDigest.getInstance(DIGEST).digest(bytes)

	private fun base64(bytes: ByteArray) = Base64.encode(bytes)

	// A PKCS#7 SignedData holding the certificate and the signature, with no content of its own.
	private fun block(identity: SigningIdentity, signature: ByteArray): ByteArray {
		val sha256 = Der.sequence(Der.oid(OID_SHA256), Der.nullValue())
		val certificate = identity.certificate
		val signer = Der.sequence(
			Der.integer(BigInteger.ONE),
			Der.sequence(certificate.issuerX500Principal.encoded, Der.integer(certificate.serialNumber)),
			sha256,
			Der.sequence(Der.oid(OID_RSA), Der.nullValue()),
			Der.octetString(signature)
		)
		val signedData = Der.sequence(
			Der.integer(BigInteger.ONE),
			Der.set(sha256),
			Der.sequence(Der.oid(OID_DATA)),
			Der.context(0, certificate.encoded),
			Der.set(signer)
		)
		return Der.sequence(Der.oid(OID_SIGNED_DATA), Der.context(0, signedData))
	}
}
