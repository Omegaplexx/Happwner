package com.happwner.repack

import java.io.InputStream
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec

// The RSA key an apk is signed with and its certificate.
class SigningIdentity(val key: PrivateKey, val certificate: X509Certificate) {

	companion object {
		// A PKCS#8 key and a certificate in PEM or DER.
		fun read(pkcs8: InputStream, certificate: InputStream): SigningIdentity {
			val key = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pkcs8.use { it.readBytes() }))
			val cert = certificate.use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
			return SigningIdentity(key, cert as X509Certificate)
		}
	}
}
