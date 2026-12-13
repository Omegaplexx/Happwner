package com.happwner.repack

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

class ApkEntry(val name: String, val data: ByteArray, val stored: Boolean)

// An archive's three parts, apart because the v2 signature goes between the first two.
class ZipParts(val contents: ByteArray, val directory: ByteArray, val end: ByteArray)

object ApkArchive {

	private const val LOCAL_HEADER = 0x04034b50
	private const val CENTRAL_HEADER = 0x02014b50
	private const val END_RECORD = 0x06054b50
	private const val VERSION = 20
	private const val LOCAL_HEADER_SIZE = 30
	private const val CENTRAL_HEADER_SIZE = 46
	private const val END_RECORD_SIZE = 22
	private const val METHOD_STORED = 0
	private const val METHOD_DEFLATED = 8
	private const val UTF8_NAMES = 0x0800
	// 1980-01-01 00:00, the same for every entry so that a run's output does not depend on its clock.
	private const val DOS_DATE = 0x0021
	private const val ALIGNMENT_EXTRA_ID = 0xd935
	private const val MIN_EXTRA = 4
	private const val STORED_ALIGNMENT = 4
	private const val LIBRARY_ALIGNMENT = 16384

	fun read(file: File): List<ApkEntry> = ZipFile(file).use { zip ->
		zip.entries().asSequence().filterNot { it.isDirectory }.map { entry ->
			ApkEntry(entry.name, zip.getInputStream(entry).use { it.readBytes() }, entry.method == ZipEntry.STORED)
		}.toList()
	}

	// Stored entries start on the boundary the system maps them from: the resource table on 4 bytes and
	// a native library on a 16 KB page.
	fun write(entries: List<ApkEntry>): ZipParts {
		val contents = ByteArrayOutputStream()
		val directory = ByteArrayOutputStream()
		for (entry in entries) {
			val body = if (entry.stored) entry.data else deflate(entry.data)
			val record = Record(entry, body.size)
			val offset = contents.size()
			val extra = alignmentExtra(offset + LOCAL_HEADER_SIZE + record.name.size, alignment(entry))

			contents.write(localHeader(record, extra.size))
			contents.write(record.name)
			contents.write(extra)
			contents.write(body)

			directory.write(centralHeader(record, offset))
			directory.write(record.name)
		}
		val end = ByteBuffer.allocate(END_RECORD_SIZE).order(ByteOrder.LITTLE_ENDIAN)
			.putInt(END_RECORD).putShort(0).putShort(0)
			.putShort(entries.size.toShort()).putShort(entries.size.toShort())
			.putInt(directory.size()).putInt(contents.size()).putShort(0)
		return ZipParts(contents.toByteArray(), directory.toByteArray(), end.array())
	}

	private class Record(entry: ApkEntry, val packed: Int) {
		val name = entry.name.toByteArray(Charsets.UTF_8)
		val unpacked = entry.data.size
		val method = if (entry.stored) METHOD_STORED else METHOD_DEFLATED
		val crc = CRC32().apply { update(entry.data) }.value.toInt()
	}

	private fun alignment(entry: ApkEntry) = when {
		!entry.stored -> 1
		entry.name.endsWith(".so") -> LIBRARY_ALIGNMENT
		else -> STORED_ALIGNMENT
	}

	// Zero bytes of padding, in an extra field of their own so that no reader trips over them.
	private fun alignmentExtra(dataOffset: Int, alignment: Int): ByteArray {
		var padding = (alignment - dataOffset % alignment) % alignment
		if (padding in 1 until MIN_EXTRA) padding += alignment
		val extra = ByteBuffer.allocate(padding).order(ByteOrder.LITTLE_ENDIAN)
		if (padding > 0) extra.putShort(ALIGNMENT_EXTRA_ID.toShort()).putShort((padding - MIN_EXTRA).toShort())
		return extra.array()
	}

	private fun localHeader(record: Record, extraLength: Int): ByteArray {
		val buffer = ByteBuffer.allocate(LOCAL_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
			.putInt(LOCAL_HEADER).putShort(VERSION.toShort())
		return putFields(buffer, record, extraLength).array()
	}

	private fun centralHeader(record: Record, offset: Int): ByteArray {
		val buffer = ByteBuffer.allocate(CENTRAL_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
			.putInt(CENTRAL_HEADER).putShort(VERSION.toShort()).putShort(VERSION.toShort())
		return putFields(buffer, record, 0)
			.putShort(0).putShort(0).putShort(0).putInt(0).putInt(offset).array()
	}

	// What both headers hold after their version: flags, method, time, crc, sizes and the lengths.
	private fun putFields(buffer: ByteBuffer, record: Record, extraLength: Int): ByteBuffer =
		buffer.putShort(UTF8_NAMES.toShort()).putShort(record.method.toShort())
			.putShort(0).putShort(DOS_DATE.toShort())
			.putInt(record.crc).putInt(record.packed).putInt(record.unpacked)
			.putShort(record.name.size.toShort()).putShort(extraLength.toShort())

	private fun deflate(data: ByteArray): ByteArray {
		val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
		val out = ByteArrayOutputStream()
		DeflaterOutputStream(out, deflater).use { it.write(data) }
		deflater.end()
		return out.toByteArray()
	}
}
