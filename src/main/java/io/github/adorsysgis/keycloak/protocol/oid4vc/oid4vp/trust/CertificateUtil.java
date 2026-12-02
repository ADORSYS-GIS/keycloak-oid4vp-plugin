package io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.trust;

import java.io.ByteArrayInputStream;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.JavaAlgorithm;
import org.keycloak.jose.jws.crypto.HashUtils;

public final class CertificateUtil {

    private CertificateUtil() {}

    public static X509Certificate parseCertificate(String base64OrPem) throws CertificateException {
        String normalized = base64OrPem
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s", "");
        return parseCertificate(Base64.getDecoder().decode(normalized));
    }

    public static X509Certificate parseCertificate(byte[] der) throws CertificateException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
    }

    /**
     * Validates that the certificate is currently valid and belongs to the expected public key.
     *
     * @throws VerificationException if the certificate is expired, not yet valid, or bound to
     *     another public key.
     */
    public static void validateAccessCertificate(X509Certificate certificate, PublicKey expectedPublicKey)
            throws VerificationException {
        Objects.requireNonNull(certificate, "The access certificate is required.");
        Objects.requireNonNull(expectedPublicKey, "The expected public key is required.");

        try {
            certificate.checkValidity();
        } catch (CertificateException e) {
            throw new VerificationException("The access certificate is not valid.", e);
        }

        if (!matchesPublicKey(certificate, expectedPublicKey)) {
            throw new VerificationException("The access certificate does not match the OpenID4VP signing key.");
        }
    }

    /** Returns whether the certificate was issued for the expected public key. */
    public static boolean matchesPublicKey(X509Certificate certificate, PublicKey expectedPublicKey) {
        return Arrays.equals(certificate.getPublicKey().getEncoded(), expectedPublicKey.getEncoded());
    }

    static String sha256Fingerprint(X509Certificate certificate) {
        try {
            return HexFormat.of().formatHex(HashUtils.hash(JavaAlgorithm.SHA256, certificate.getEncoded()));
        } catch (Exception e) {
            throw new IllegalStateException("Could not calculate certificate fingerprint", e);
        }
    }
}
