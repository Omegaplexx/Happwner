package com.happwner.repack

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

// Package and scheme edits in compiled Android XML. Existing string indices/resource IDs are
// preserved; new strings are appended and data elements are cloned from the redirect template.
object AxmlManifest {

	private const val RES_XML = 0x0003
	private const val RES_STRING_POOL = 0x0001
	private const val RES_START_ELEMENT = 0x0102
	private const val RES_END_ELEMENT = 0x0103
	private const val POOL_HEADER_SIZE = 28
	private const val ELEMENT_HEADER_SIZE = 16
	private const val ATTRIBUTE_SIZE = 20
	private const val UTF8_FLAG = 0x100
	private const val SORTED_FLAG = 0x1
	private const val NO_NAMESPACE = -1
	private const val ANDROID_NAMESPACE = "http://schemas.android.com/apk/res/android"
	private const val TYPE_STRING = 0x00000003
	private val SCHEME = Regex("[A-Za-z][A-Za-z0-9+.-]*")

	// Where the string pool and the manifest tag's package attribute start.
	private class Location(val pool: Int, val attribute: Int)

	fun packageName(manifest: ByteArray): String {
		val buffer = wrap(manifest)
		val location = locate(buffer)
		return string(buffer, location.pool, buffer.getInt(location.attribute + 16))
	}

	fun withPackage(manifest: ByteArray, name: String): ByteArray {
		val location = locate(wrap(manifest))
		val index = wrap(manifest).getInt(location.pool + 8)
		val grown = appendString(manifest, location.pool, name)
		// The pool precedes the element, so the attribute moved by as much as the pool grew.
		val attribute = location.attribute + grown.size - manifest.size
		wrap(grown).apply {
			putInt(attribute + 8, index)
			putInt(attribute + 16, index)
		}
		return grown
	}

	/** Schemes of VIEW activities, not package-visibility queries, receivers or services. */
	fun schemes(manifest: ByteArray): List<String> {
		val buffer = wrap(manifest)
		val pool = locatePool(buffer)
		val result = linkedSetOf<String>()
		val stack = ArrayDeque<String>()
		var filter: MutableList<String>? = null
		var view = false
		for (offset in chunks(buffer)) {
			when (type(buffer, offset)) {
				RES_START_ELEMENT -> {
					val name = string(buffer, pool, buffer.getInt(offset + 20))
					if (name == "intent-filter" && stack.lastOrNull() in listOf("activity", "activity-alias")) {
						filter = mutableListOf()
						view = false
					} else if (filter != null && stack.lastOrNull() == "intent-filter") {
						if (name == "action") view = view || hasValue(buffer, pool, offset, "android.intent.action.VIEW")
						if (name == "data") attribute(buffer, pool, offset, "scheme")?.let { attr ->
							attributeString(buffer, pool, attr)?.let { filter.add(it) }
						}
					}
					stack.addLast(name)
				}
				RES_END_ELEMENT -> {
					if (stack.removeLast() == "intent-filter" && filter != null) {
						if (view) result.addAll(filter)
						filter = null
					}
				}
			}
		}
		return result.toList()
	}

	/** Adds the supplied schemes to Happanion's existing VIEW/BROWSABLE intent filter. */
	fun withSchemes(manifest: ByteArray, schemes: Collection<String>): ByteArray {
		val wanted = schemes.map { it.trim() }
			.filter { it.matches(SCHEME) }
			.toSet()
		if (wanted.isEmpty()) return manifest
		val missing = wanted - schemes(manifest).toSet()
		var result = manifest
		for (scheme in missing) {
			val pool = locatePool(wrap(result))
			var index = findString(wrap(result), pool, scheme)
			if (index == null) {
				index = wrap(result).getInt(pool + 8)
				result = appendString(result, pool, scheme)
			}
			result = insertData(result, pool, index)
		}
		return result
	}

	private fun wrap(bytes: ByteArray) = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

	private fun type(buffer: ByteBuffer, offset: Int) = buffer.getShort(offset).toInt() and 0xffff

	private fun chunks(buffer: ByteBuffer): List<Int> {
		require(buffer.limit() >= 8 && type(buffer, 0) == RES_XML && buffer.getInt(4) == buffer.limit()) { "Not a complete binary XML" }
		val offsets = mutableListOf<Int>()
		var at = 8
		while (at < buffer.limit()) {
			require(at <= buffer.limit() - 8) { "Truncated XML chunk" }
			val size = buffer.getInt(at + 4)
			require(size >= 8 && size <= buffer.limit() - at) { "Broken XML chunk at $at" }
			offsets += at
			at += size
		}
		return offsets
	}

	private fun attribute(buffer: ByteBuffer, pool: Int, element: Int, name: String): Int? {
		val first = element + ELEMENT_HEADER_SIZE + (buffer.getShort(element + 24).toInt() and 0xffff)
		val size = buffer.getShort(element + 26).toInt() and 0xffff
		val count = buffer.getShort(element + 28).toInt() and 0xffff
		require(size == ATTRIBUTE_SIZE && first + count * size <= element + buffer.getInt(element + 4)) { "Invalid attributes" }
		return (0 until count).map { first + it * size }.firstOrNull {
			attributeNamespace(buffer, pool, it) == ANDROID_NAMESPACE && string(buffer, pool, buffer.getInt(it + 4)) == name
		}
	}

	private fun attributeString(buffer: ByteBuffer, pool: Int, attr: Int): String? {
		if ((buffer.get(attr + 15).toInt() and 0xff) != TYPE_STRING) return null
		return string(buffer, pool, buffer.getInt(attr + 16))
	}

	private fun locate(buffer: ByteBuffer): Location {
		require(buffer.limit() >= 8 && type(buffer, 0) == RES_XML) { "Not a binary XML" }
		var pool = -1
		var offset = 8
		while (offset + 8 <= buffer.limit()) {
			val size = buffer.getInt(offset + 4)
			require(size >= 8 && offset + size <= buffer.limit()) { "Broken chunk at $offset" }
			when (type(buffer, offset)) {
				RES_STRING_POOL -> if (pool < 0) pool = offset
				RES_START_ELEMENT -> {
					require(pool >= 0) { "No string pool before the first element" }
					return Location(pool, packageAttribute(buffer, pool, offset))
				}
			}
			offset += size
		}
		error("No manifest element")
	}

	private fun locatePool(buffer: ByteBuffer): Int =
		chunks(buffer).firstOrNull { type(buffer, it) == RES_STRING_POOL } ?: error("No string pool")

	private fun findString(buffer: ByteBuffer, pool: Int, value: String): Int? =
		(0 until buffer.getInt(pool + 8)).firstOrNull { string(buffer, pool, it) == value }

	private fun attributeNamespace(buffer: ByteBuffer, pool: Int, attribute: Int): String? {
		val index = buffer.getInt(attribute)
		return if (index == NO_NAMESPACE) null else string(buffer, pool, index)
	}

	private fun insertData(manifest: ByteArray, pool: Int, scheme: Int): ByteArray {
		val buffer = wrap(manifest)
		var offset = 8
		while (offset + 8 <= buffer.limit()) {
			val size = buffer.getInt(offset + 4)
			if (type(buffer, offset) == RES_START_ELEMENT &&
				string(buffer, pool, buffer.getInt(offset + 20)) == "intent-filter") {
				val end = findMatchingEnd(buffer, offset)
				if (hasViewBrowsable(buffer, pool, offset, end)) {
					// Clone a scheme-only node from the compiled template. This retains the
					// resource-map index for android:scheme and the exact Res_value layout.
					val node = chunks(buffer).firstOrNull { at ->
						at > offset && at < end && type(buffer, at) == RES_START_ELEMENT &&
							string(buffer, pool, buffer.getInt(at + 20)) == "data" &&
							buffer.getShort(at + 28).toInt() == 1 && attribute(buffer, pool, at, "scheme") != null
					} ?: error("The redirect template has no scheme-only data node")
					val attr = attribute(buffer, pool, node, "scheme")!!
					val start = manifest.copyOfRange(node, node + buffer.getInt(node + 4))
					wrap(start).apply { putInt(attr - node + 8, scheme); putInt(attr - node + 16, scheme) }
					val finish = findMatchingEnd(buffer, node)
					return insertChunk(manifest, end, start, manifest.copyOfRange(finish, finish + buffer.getInt(finish + 4)))
				}
			}
			offset += size
		}
		error("The APK has no redirect VIEW/BROWSABLE filter")
	}

	private fun hasViewBrowsable(buffer: ByteBuffer, pool: Int, start: Int, end: Int): Boolean {
		var offset = start + buffer.getInt(start + 4)
		var action = false
		var browsable = false
		while (offset < end) {
			val size = buffer.getInt(offset + 4)
			if (type(buffer, offset) == RES_START_ELEMENT) {
				when (string(buffer, pool, buffer.getInt(offset + 20))) {
					"action" -> action = action || hasValue(buffer, pool, offset, "android.intent.action.VIEW")
					"category" -> browsable = browsable || hasValue(buffer, pool, offset, "android.intent.category.BROWSABLE")
				}
			}
			offset += size
		}
		return action && browsable
	}

	private fun hasValue(buffer: ByteBuffer, pool: Int, element: Int, expected: String): Boolean {
		return attribute(buffer, pool, element, "name")?.let { attributeString(buffer, pool, it) == expected } ?: false
	}

	private fun findMatchingEnd(buffer: ByteBuffer, start: Int): Int {
		var depth = 0
		var offset = start
		while (offset + 8 <= buffer.limit()) {
			val size = buffer.getInt(offset + 4)
			when (type(buffer, offset)) {
				RES_START_ELEMENT -> depth++
				RES_END_ELEMENT -> {
					depth--
					if (depth == 0) return offset
				}
			}
			offset += size
		}
		error("Unclosed intent-filter")
	}

	private fun insertChunk(manifest: ByteArray, at: Int, start: ByteArray, end: ByteArray): ByteArray {
		val result = ByteArray(manifest.size + start.size + end.size)
		manifest.copyInto(result, 0, 0, at)
		start.copyInto(result, at)
		end.copyInto(result, at + start.size)
		manifest.copyInto(result, at + start.size + end.size, at)
		wrap(result).putInt(4, result.size)
		return result
	}

	private fun packageAttribute(buffer: ByteBuffer, pool: Int, element: Int): Int {
		require(string(buffer, pool, buffer.getInt(element + 20)) == "manifest") { "The first element is not a manifest" }
		val first = element + ELEMENT_HEADER_SIZE + (buffer.getShort(element + 24).toInt() and 0xffff)
		val size = buffer.getShort(element + 26).toInt() and 0xffff
		val count = buffer.getShort(element + 28).toInt() and 0xffff
		require(size == ATTRIBUTE_SIZE) { "Unexpected attribute size $size" }
		for (index in 0 until count) {
			val attribute = first + index * size
			val named = string(buffer, pool, buffer.getInt(attribute + 4)) == "package"
			if (named && buffer.getInt(attribute) == NO_NAMESPACE) return attribute
		}
		error("The manifest has no package attribute")
	}

	private fun string(buffer: ByteBuffer, pool: Int, index: Int): String {
		require(index in 0 until buffer.getInt(pool + 8)) { "String $index is not in the pool" }
		val bytes = buffer.array()
		var at = pool + buffer.getInt(pool + 20) + buffer.getInt(pool + POOL_HEADER_SIZE + index * 4)
		if (buffer.getInt(pool + 16) and UTF8_FLAG != 0) {
			at += lengthSize8(bytes, at)
			val length = length8(bytes, at)
			return String(bytes, at + lengthSize8(bytes, at), length, Charsets.UTF_8)
		}
		val first = buffer.getShort(at).toInt() and 0xffff
		val wide = first and 0x8000 != 0
		val length = if (wide) ((first and 0x7fff) shl 16) or (buffer.getShort(at + 2).toInt() and 0xffff) else first
		return String(bytes, at + if (wide) 4 else 2, length * 2, Charsets.UTF_16LE)
	}

	private fun lengthSize8(bytes: ByteArray, at: Int) = if (bytes[at].toInt() and 0x80 != 0) 2 else 1

	private fun length8(bytes: ByteArray, at: Int): Int {
		val first = bytes[at].toInt() and 0xff
		return if (first and 0x80 != 0) ((first and 0x7f) shl 8) or (bytes[at + 1].toInt() and 0xff) else first
	}

	// The manifest with name added as the pool's last string; the old pool's count is its index.
	private fun appendString(manifest: ByteArray, pool: Int, name: String): ByteArray {
		val buffer = wrap(manifest)
		val count = buffer.getInt(pool + 8)
		val flags = buffer.getInt(pool + 16)
		val stringsStart = buffer.getInt(pool + 20)
		val chunkSize = buffer.getInt(pool + 4)
		require(buffer.getInt(pool + 12) == 0) { "Styled strings are not supported" }

		val offsetsEnd = pool + POOL_HEADER_SIZE + count * 4
		val data = manifest.copyOfRange(pool + stringsStart, pool + chunkSize)

		val grown = ByteArrayOutputStream()
		grown.write(manifest, pool, offsetsEnd - pool)
		grown.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(data.size).array())
		grown.write(data)
		grown.write(encode(name, flags and UTF8_FLAG != 0))
		while (grown.size() % 4 != 0) grown.write(0)
		val newPool = grown.toByteArray()
		wrap(newPool).apply {
			putInt(4, newPool.size)
			putInt(8, count + 1)
			putInt(16, flags and SORTED_FLAG.inv())
			putInt(20, stringsStart + 4)
		}

		val result = ByteArrayOutputStream()
		result.write(manifest, 0, pool)
		result.write(newPool)
		result.write(manifest, pool + chunkSize, manifest.size - pool - chunkSize)
		return result.toByteArray().also { wrap(it).putInt(4, it.size) }
	}

	private fun encode(text: String, utf8: Boolean): ByteArray {
		val out = ByteArrayOutputStream()
		if (utf8) {
			val bytes = text.toByteArray(Charsets.UTF_8)
			writeLength8(out, text.length)
			writeLength8(out, bytes.size)
			out.write(bytes)
			out.write(0)
		} else {
			writeLength16(out, text.length)
			out.write(text.toByteArray(Charsets.UTF_16LE))
			out.write(0)
			out.write(0)
		}
		return out.toByteArray()
	}

	private fun writeLength8(out: ByteArrayOutputStream, length: Int) {
		if (length > 0x7f) out.write((length shr 8) or 0x80)
		out.write(length and 0xff)
	}

	private fun writeLength16(out: ByteArrayOutputStream, length: Int) {
		if (length > 0x7fff) writeShort(out, (length shr 16) or 0x8000)
		writeShort(out, length and 0xffff)
	}

	private fun writeShort(out: ByteArrayOutputStream, value: Int) {
		out.write(value and 0xff)
		out.write(value shr 8)
	}
}
