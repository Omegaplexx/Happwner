package com.happwner.repack

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.Signature

// The v2 signature, which Android 7 and later check instead of the jar one: a block put between the
// entries and the central directory, holding a signature over a digest of all three parts.
internal object ApkSignerV2 {

	private const val BLOCK_ID = 0x7109871a
	private const val RSA_PKCS1_SHA256 = 0x0103
	private const val MAGIC_LOW = 0x20676953204b5041L
	private const val MAGIC_HIGH = 0x3234206b636f6c42L
	private const val CHUNK_SIZE = 1 shl 20
	private const val DIRECTORY_OFFSET_FIELD = 16
	private const val LEAF_PREFIX = 0xa5
	private const val ROOT_PREFIX = 0x5a

	// The signed archive: the parts of an unsigned one with the block between the first two.
	fun sign(parts: ZipParts, identity: SigningIdentity): ByteArray {
		val digest = digest(parts)
		val block = block(digest, identity)
		val end = parts.end.copyOf()
		ByteBuffer.wrap(end).order(ByteOrder.LITTLE_ENDIAN).putInt(DIRECTORY_OFFSET_FIELD, parts.contents.size + block.size)
		return parts.contents + block + parts.directory + end
	}

	// A digest of 1 MB chunks, each prefixed 0xa5 and its length, and over those a root prefixed 0x5a and
	// the chunk count. The end record is read with its directory offset where the block begins, which in
	// an unsigned archive is where it already points.
	private fun digest(parts: ZipParts): ByteArray {
		val sha256 = MessageDigest.getInstance("SHA-256")
		val chunks = ByteArrayOutputStream()
		var count = 0
		for (section in listOf(parts.contents, parts.directory, parts.end)) {
			for (start in section.indices step CHUNK_SIZE) {
				val length = minOf(CHUNK_SIZE, section.size - start)
				sha256.update(LEAF_PREFIX.toByte())
				sha256.update(littleEndian(length))
				sha256.update(section, start, length)
				chunks.write(sha256.digest())
				count++
			}
		}
		sha256.update(ROOT_PREFIX.toByte())
		sha256.update(littleEndian(count))
		sha256.update(chunks.toByteArray())
		return sha256.digest()
	}

	private fun block(digest: ByteArray, identity: SigningIdentity): ByteArray {
		val certificate = identity.certificate.encoded
		val digests = prefixed(littleEndian(RSA_PKCS1_SHA256) + prefixed(digest))
		val signedData = prefixed(digests) + prefixed(prefixed(certificate)) + prefixed(ByteArray(0))
		val signature = Signature.getInstance("SHA256withRSA").run {
			initSign(identity.key)
			update(signedData)
			sign()
		}
		val signatures = prefixed(littleEndian(RSA_PKCS1_SHA256) + prefixed(signature))
		val signer = prefixed(prefixed(signedData) + prefixed(signatures) + prefixed(identity.certificate.publicKey.encoded))
		val pair = littleEndian(BLOCK_ID) + prefixed(signer)

		// The block's size is written before the pairs and again after them, not counting the first.
		val pairs = ByteBuffer.allocate(8 + pair.size).order(ByteOrder.LITTLE_ENDIAN).putLong(pair.size.toLong()).put(pair).array()
		val size = pairs.size + 8 + 16
		return ByteBuffer.allocate(8 + size).order(ByteOrder.LITTLE_ENDIAN)
			.putLong(size.toLong()).put(pairs).putLong(size.toLong()).putLong(MAGIC_LOW).putLong(MAGIC_HIGH)
			.array()
	}

	private fun littleEndian(value: Int) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array()

	// The bytes with their length in front, as the format writes every field.
	private fun prefixed(bytes: ByteArray) = littleEndian(bytes.size) + bytes
}
