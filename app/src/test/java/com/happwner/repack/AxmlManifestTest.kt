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
}
