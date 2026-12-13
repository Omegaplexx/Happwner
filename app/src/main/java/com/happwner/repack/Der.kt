package com.happwner.repack

import java.io.ByteArrayOutputStream
import java.math.BigInteger

// The few ASN.1 DER encodings a PKCS#7 signature block is made of.
internal object Der {

	private const val INTEGER = 0x02
	private const val OCTET_STRING = 0x04
	private const val NULL = 0x05
	private const val OBJECT_IDENTIFIER = 0x06
	private const val SEQUENCE = 0x30
	private const val SET = 0x31
	private const val CONTEXT_CONSTRUCTED = 0xa0

	fun sequence(vararg parts: ByteArray) = tlv(SEQUENCE, *parts)

	fun set(vararg parts: ByteArray) = tlv(SET, *parts)

	fun context(number: Int, vararg parts: ByteArray) = tlv(CONTEXT_CONSTRUCTED or number, *parts)

	fun integer(value: BigInteger) = tlv(INTEGER, value.toByteArray())

	fun octetString(bytes: ByteArray) = tlv(OCTET_STRING, bytes)

	fun nullValue() = tlv(NULL)

	fun oid(dotted: String): ByteArray {
		val arcs = dotted.split('.').map { it.toLong() }
		val body = ByteArrayOutputStream()
		body.write((arcs[0] * 40 + arcs[1]).toInt())
		for (arc in arcs.drop(2)) {
			val groups = generateSequence(arc) { it shr 7 }.takeWhile { it > 0 }.ifEmpty { sequenceOf(0L) }.toList().reversed()
			groups.forEachIndexed { i, group -> body.write((group and 0x7f).toInt() or if (i < groups.lastIndex) 0x80 else 0) }
		}
		return tlv(OBJECT_IDENTIFIER, body.toByteArray())
	}

	private fun tlv(tag: Int, vararg parts: ByteArray): ByteArray {
		val length = parts.sumOf { it.size }
		val out = ByteArrayOutputStream()
		out.write(tag)
		when {
			length < 0x80 -> out.write(length)
			length < 0x100 -> { out.write(0x81); out.write(length) }
			length < 0x10000 -> { out.write(0x82); out.write(length shr 8); out.write(length and 0xff) }
			else -> { out.write(0x83); out.write(length shr 16); out.write(length shr 8 and 0xff); out.write(length and 0xff) }
		}
		parts.forEach(out::write)
		return out.toByteArray()
	}
}
