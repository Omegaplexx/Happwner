package com.happwner.repack

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AxmlManifestTest {

	private val manifest = RepackFixtures.manifest()

	@Test
	fun `the package a manifest was built with is read`() {
		assertEquals("com.happproxy", AxmlManifest.packageName(manifest))
	}

	@Test
	fun `a manifest takes any package name, short or long`() {
		for (name in listOf("a.b", "su.happ.proxyutility", "com.v2raytun.android", "llc.itdev.incy", "a." + "b".repeat(200))) {
			assertEquals(name, AxmlManifest.packageName(AxmlManifest.withPackage(manifest, name)))
		}
	}

	@Test
	fun `a renamed manifest is still a whole file whose chunks add up`() {
		val renamed = AxmlManifest.withPackage(manifest, "com.v2raytun.android")
		val buffer = ByteBuffer.wrap(renamed).order(ByteOrder.LITTLE_ENDIAN)
		assertEquals(renamed.size, buffer.getInt(4))
		var offset = 8
		while (offset < renamed.size) offset += buffer.getInt(offset + 4)
		assertEquals(renamed.size, offset)
	}

	@Test
	fun `a second rename replaces the first`() {
		val once = AxmlManifest.withPackage(manifest, "llc.itdev.incy")
		assertEquals("com.happproxy", AxmlManifest.packageName(AxmlManifest.withPackage(once, "com.happproxy")))
	}

	@Test
	fun `bytes that are not a binary manifest are refused`() {
		assertThrows(IllegalArgumentException::class.java) { AxmlManifest.packageName(ByteArray(40)) }
		assertThrows(IllegalArgumentException::class.java) { AxmlManifest.withPackage("<manifest/>".toByteArray(), "a.b") }
	}

	@Test
	fun `adding no schemes keeps the manifest unchanged`() {
		assertEquals(manifest.toList(), AxmlManifest.withSchemes(manifest, emptyList()).toList())
	}

	@Test
	fun `schemes are copied into the view browsable filter`() {
		val patched = AxmlManifest.withSchemes(manifest, listOf("transfer", "TRANSFER", "bad scheme"))
		assertEquals(AxmlManifest.schemes(manifest) + listOf("transfer", "TRANSFER"), AxmlManifest.schemes(patched))
		val buffer = ByteBuffer.wrap(patched).order(ByteOrder.LITTLE_ENDIAN)
		var at = 8
		while (at < patched.size) {
			val size = buffer.getInt(at + 4)
			org.junit.Assert.assertTrue(size >= 8)
			at += size
		}
		assertEquals(patched.size, at)
		assertEquals(patched.toList(), AxmlManifest.withSchemes(patched, listOf("transfer")).toList())
	}

	@Test
	fun `a renamed manifest keeps its package when new scheme strings enlarge its pool`() {
		val name = "com.example.replacement"
		val renamed = AxmlManifest.withPackage(manifest, name)
		val result = AxmlManifest.withSchemes(renamed, listOf("custom+import", "custom-import", "Custom.Scheme"))
		assertEquals(name, AxmlManifest.packageName(result))
		assertEquals(AxmlManifest.schemes(manifest) + listOf("custom+import", "custom-import", "Custom.Scheme"), AxmlManifest.schemes(result))
	}

	@Test
	fun `a broken chunk fails instead of looping while reading schemes`() {
		val broken = manifest.copyOf()
		ByteBuffer.wrap(broken).order(ByteOrder.LITTLE_ENDIAN).putInt(12, 0)
		assertThrows(IllegalArgumentException::class.java) { AxmlManifest.schemes(broken) }
	}

	@Test
	fun `receiver filters are not mistaken for activity link schemes`() {
		val original = AxmlManifest.schemes(manifest)
		org.junit.Assert.assertTrue(original.isNotEmpty())
		// The fixture is UTF-16; both names occupy the same number of bytes.
		val source = "activity".toByteArray(Charsets.UTF_16LE)
		val replacement = "receiver".toByteArray(Charsets.UTF_16LE)
		val changed = manifest.copyOf()
		val at = (0..changed.size - source.size).first { start -> source.indices.all { changed[start + it] == source[it] } }
		replacement.copyInto(changed, at)
		assertEquals(emptyList<String>(), AxmlManifest.schemes(changed))
	}
}
