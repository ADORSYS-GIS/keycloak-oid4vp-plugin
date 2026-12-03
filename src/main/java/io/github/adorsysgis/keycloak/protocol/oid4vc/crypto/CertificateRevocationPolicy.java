package io.github.adorsysgis.keycloak.protocol.oid4vc.crypto;

/**
 * Plugin-wide policy for checking certificate revocation through CRL distribution points.
 *
 * <p>When enabled, failure to obtain or validate a CRL rejects the certificate chain. This
 * fail-closed policy avoids accepting a certificate whose revocation status is unknown.
 */
public record CertificateRevocationPolicy(
        boolean enabled, int connectTimeoutMillis, int readTimeoutMillis, int cacheLifespanSeconds) {

    public static final int DEFAULT_CONNECT_TIMEOUT_MILLIS = 2000;
    public static final int DEFAULT_READ_TIMEOUT_MILLIS = 2000;
    public static final int DEFAULT_CACHE_LIFESPAN_SECONDS = 300;

    public CertificateRevocationPolicy {
        if (connectTimeoutMillis <= 0 || readTimeoutMillis <= 0 || cacheLifespanSeconds <= 0) {
            throw new IllegalArgumentException("Certificate revocation timeouts and cache lifespan must be positive");
        }
    }

    public static CertificateRevocationPolicy disabled() {
        return new CertificateRevocationPolicy(
                false, DEFAULT_CONNECT_TIMEOUT_MILLIS, DEFAULT_READ_TIMEOUT_MILLIS, DEFAULT_CACHE_LIFESPAN_SECONDS);
    }
}
