package io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.trust;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.adorsysgis.keycloak.protocol.oid4vc.crypto.TestCryptoUtils;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Date;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.common.VerificationException;
import org.keycloak.common.crypto.CryptoIntegration;

class CertificateUtilTest {

    @BeforeAll
    static void setup() {
        CryptoIntegration.init(CertificateUtilTest.class.getClassLoader());
    }

    @Test
    void acceptsACertificateForTheExpectedPublicKey() throws Exception {
        KeyPair keyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate certificate = TestCryptoUtils.createSelfSignedCaCert(keyPair);

        assertDoesNotThrow(() -> CertificateUtil.validateAccessCertificate(certificate, keyPair.getPublic()));
    }

    @Test
    void rejectsACertificateForAnotherPublicKey() throws Exception {
        KeyPair certificateKeyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        KeyPair otherKeyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate certificate = TestCryptoUtils.createSelfSignedCaCert(certificateKeyPair);

        VerificationException exception = assertThrows(
                VerificationException.class,
                () -> CertificateUtil.validateAccessCertificate(certificate, otherKeyPair.getPublic()));

        assertEquals("The access certificate does not match the OpenID4VP signing key.", exception.getMessage());
    }

    @Test
    void rejectsAnExpiredCertificate() throws Exception {
        KeyPair keyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        long now = System.currentTimeMillis();
        X509Certificate certificate = TestCryptoUtils.createLeafCert(
                keyPair,
                keyPair,
                null,
                "CN=Expired",
                false,
                null,
                new Date(now - 7_200_000L),
                new Date(now - 3_600_000L));

        VerificationException exception = assertThrows(
                VerificationException.class,
                () -> CertificateUtil.validateAccessCertificate(certificate, keyPair.getPublic()));

        assertEquals("The access certificate is not valid.", exception.getMessage());
    }
}
