package com.happwner.repack

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.Signature
import java.util.jar.JarFile
import java.util.zip.ZipFile
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RepackagerTest {

	@get:Rule
	val folder = TemporaryFolder()

	private companion object {
		const val CHUNK = 1 shl 20
	}

	private val identity = RepackFixtures.identity()
	private val entries = RepackFixtures.entries()

	private fun repack(packageName: String = "llc.itdev.incy"): File {
		val source = RepackFixtures.write(entries, folder.newFile("source.apk"))
		return folder.newFile("target.apk").also { Repackager.rename(source, packageName, identity, it) }
	}

	private fun bytes(zip: ZipFile, name: String) = zip.getInputStream(zip.getEntry(name)).use { it.readBytes() }

	@Test
	fun `the manifest names the new package and every other entry is as it was`() {
		ZipFile(repack()).use { zip ->
			assertEquals("llc.itdev.incy", AxmlManifest.packageName(bytes(zip, "AndroidManifest.xml")))
			for (entry in entries.filter { it.name != "AndroidManifest.xml" && !it.name.startsWith("META-INF/") }) {
				assertArrayEquals(entry.name, entry.data, bytes(zip, entry.name))
			}
			assertArrayEquals("kept".toByteArray(), bytes(zip, "META-INF/version-control-info.textproto"))
		}
	}

	@Test
	fun `changing package and adding schemes produces valid chunk sizes`() {
		val source = RepackFixtures.write(entries, folder.newFile("template.apk"))
		val target = folder.newFile("replacement.apk")
		Repackager.repack(source, "com.example.replacement", listOf("transfer", "client+import"), identity, target)
		ZipFile(target).use { zip ->
			val data = bytes(zip, "AndroidManifest.xml")
			assertEquals("com.example.replacement", AxmlManifest.packageName(data))
			assertTrue(AxmlManifest.schemes(data).containsAll(listOf("transfer", "client+import")))
			val buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
			var at = 8
			while (at < data.size) {
				val size = buffer.getInt(at + 4)
				assertTrue(size >= 8)
				at += size
			}
			assertEquals(data.size, at)
		}
	}

	@Test
	fun `the old signature files are replaced by new ones`() {
		ZipFile(repack()).use { zip ->
			assertNotNull(zip.getEntry("META-INF/MANIFEST.MF"))
			assertNotNull(zip.getEntry("META-INF/CERT.SF"))
			assertNotNull(zip.getEntry("META-INF/CERT.RSA"))
			assertTrue(bytes(zip, "META-INF/MANIFEST.MF").size > "old".length)
			assertNull(zip.entries().asSequence().firstOrNull { it.name.endsWith(".DSA") || it.name.endsWith(".EC") })
		}
	}

	@Test
	fun `stored entries start where the system maps them from`() {
		val data = ByteBuffer.wrap(repack().readBytes()).order(ByteOrder.LITTLE_ENDIAN)
		var offset = 0
		var stored = 0
		while (data.getInt(offset) == 0x04034b50) {
			val method = data.getShort(offset + 8).toInt()
			val packed = data.getInt(offset + 18)
			val nameLength = data.getShort(offset + 26).toInt()
			val dataAt = offset + 30 + nameLength + data.getShort(offset + 28).toInt()
			if (method == 0) {
				val name = String(data.array(), offset + 30, nameLength)
				val alignment = if (name.endsWith(".so")) 16384 else 4
				assertEquals(name, 0L, (dataAt % alignment).toLong())
				stored++
			}
			offset = dataAt + packed
		}
		assertEquals(2, stored)
	}

	@Test
	fun `the jar signature holds for every entry that is not a signature file`() {
		JarFile(repack(), true).use { jar ->
			val signed = jar.entries().asSequence().filter { !it.name.startsWith("META-INF/") }.toList()
			assertEquals(4, signed.size)
			for (entry in signed) {
				jar.getInputStream(entry).use { it.readBytes() }
				assertEquals(identity.certificate, entry.codeSigners.single().signerCertPath.certificates[0])
			}
		}
	}

	@Test
	fun `the v2 signature covers the whole archive and verifies with the certificate`() {
		val apk = ByteBuffer.wrap(repack().readBytes()).order(ByteOrder.LITTLE_ENDIAN)
		val bytes = apk.array()
		val endAt = bytes.size - 22
		val directoryAt = apk.getInt(endAt + 16)
		assertEquals("APK Sig Block 42", String(bytes, directoryAt - 16, 16))
		val blockStart = directoryAt - apk.getLong(directoryAt - 24).toInt() - 8
		assertEquals(apk.getLong(blockStart), apk.getLong(directoryAt - 24))

		// The block holds one pair: the v2 id and a value that is a signer in two layers of length prefixes.
		val pairLength = apk.getLong(blockStart + 8).toInt()
		assertEquals(0x7109871a, apk.getInt(blockStart + 16))
		val value = Pieces(bytes.copyOfRange(blockStart + 20, blockStart + 16 + pairLength))
		val signer = Pieces(Pieces(value.piece()).piece())
		val signedData = signer.piece()
		val signatures = signer.piece()
		assertArrayEquals(identity.certificate.publicKey.encoded, signer.piece())

		val digest = Pieces(Pieces(Pieces(signedData).piece()).piece()).run { int(); piece() }
		assertArrayEquals(digestOf(bytes, blockStart, directoryAt, endAt), digest)

		val signature = Pieces(Pieces(signatures).piece()).run { int(); piece() }
		val verifier = Signature.getInstance("SHA256withRSA").apply { initVerify(identity.certificate); update(signedData) }
		assertTrue(verifier.verify(signature))
	}

	private class Pieces(bytes: ByteArray) {
		private val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

		fun int() = buffer.int

		fun piece() = ByteArray(buffer.int).also { buffer.get(it) }
	}

	// The v2 digest, worked out again from the finished archive: its entries, its directory, and the end
	// record with the directory's offset where the block begins.
	private fun digestOf(bytes: ByteArray, blockStart: Int, directoryAt: Int, endAt: Int): ByteArray {
		val end = bytes.copyOfRange(endAt, bytes.size)
		ByteBuffer.wrap(end).order(ByteOrder.LITTLE_ENDIAN).putInt(16, blockStart)
		val sections = listOf(bytes.copyOfRange(0, blockStart), bytes.copyOfRange(directoryAt, endAt), end)
		val sha256 = MessageDigest.getInstance("SHA-256")
		val leaves = sections.flatMap { section ->
			(0 until section.size step CHUNK).map { start ->
				val chunk = section.copyOfRange(start, minOf(section.size, start + CHUNK))
				sha256.digest(byteArrayOf(0xa5.toByte()) + le(chunk.size) + chunk)
			}
		}
		return sha256.digest(byteArrayOf(0x5a) + le(leaves.size) + leaves.fold(ByteArray(0)) { all, leaf -> all + leaf })
	}

	private fun le(value: Int) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array()
}
