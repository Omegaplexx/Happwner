package com.happwner.client

import com.happwner.patcher.ReleaseAsset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HappanionBridgeTest {
	private fun pick(abis: List<String>, vararg names: String) =
		HappanionBridge.pickApk(names.map { ReleaseAsset(it, "https://d/$it", null) }, abis)?.url

	@Test
	fun `the build is picked by the device's ABI in its order of preference`() {
		val names = arrayOf("happanion-armeabi-v7a.apk", "happanion-arm64-v8a.apk")
		assertEquals("https://d/happanion-arm64-v8a.apk", pick(listOf("arm64-v8a", "armeabi-v7a"), *names))
		assertEquals("https://d/happanion-armeabi-v7a.apk", pick(listOf("armeabi-v7a"), *names))
		assertEquals("https://d/happanion.apk", pick(listOf("x86_64"), "happanion-arm64-v8a.apk", "happanion.apk"))
		assertEquals("https://d/happanion-arm64-v8a.apk", pick(listOf("x86_64"), "happanion-arm64-v8a.apk"))
		assertEquals("https://d/HAPPANION-ARM64-V8A.APK", pick(listOf("arm64-v8a"), "notes.txt", "HAPPANION-ARM64-V8A.APK"))
		assertEquals("https://d/happanion-armeabi-v7a.Apk", pick(listOf("armeabi-v7a"), "happanion-arm64-v8a.Apk", "happanion-armeabi-v7a.Apk"))
		assertNull(pick(listOf("arm64-v8a"), "notes.txt", "source.zip"))
	}
}
