package io.github.adorsysgis.keycloak.protocol.oid4vc.crypto;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;

final class CrlDistributionPointFetcher {

    private static final ConcurrentHashMap<URI, CachedCrl> CACHE = new ConcurrentHashMap<>();

    private CrlDistributionPointFetcher() {}

    static Collection<X509CRL> fetch(Collection<X509Certificate> certificates, CertificateRevocationPolicy policy)
            throws Exception {
        List<X509CRL> crls = new ArrayList<>();
        for (X509Certificate certificate : certificates) {
            List<URI> uris = distributionPoints(certificate);
            if (uris.isEmpty()) {
                throw new IllegalStateException("Certificate does not declare a CRL distribution point");
            }
            Exception failure = null;
            for (URI uri : uris) {
                try {
                    crls.add(fetch(uri, policy));
                    failure = null;
                    break;
                } catch (Exception e) {
                    failure = e;
                }
            }
            if (failure != null) {
                throw failure;
            }
        }
        return crls;
    }

    private static X509CRL fetch(URI uri, CertificateRevocationPolicy policy) throws Exception {
        CachedCrl cached = CACHE.get(uri);
        long now = System.currentTimeMillis();
        if (cached != null && cached.expiresAtMillis() > now) {
            return cached.crl();
        }
        if (!"http".equalsIgnoreCase(uri.getScheme()) && !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("CRL distribution point must use HTTP or HTTPS");
        }
        HttpURLConnection connection = (HttpURLConnection) uri.toURL().openConnection();
        connection.setConnectTimeout(policy.connectTimeoutMillis());
        connection.setReadTimeout(policy.readTimeoutMillis());
        connection.setInstanceFollowRedirects(false);
        connection.setRequestProperty("Accept", "application/pkix-crl, application/x-pkcs7-crl");
        try (InputStream input = connection.getInputStream()) {
            X509CRL crl = (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(input);
            long configuredExpiry = now + policy.cacheLifespanSeconds() * 1000L;
            long crlExpiry = crl.getNextUpdate() == null
                    ? configuredExpiry
                    : crl.getNextUpdate().getTime();
            CACHE.put(uri, new CachedCrl(crl, Math.min(configuredExpiry, crlExpiry)));
            return crl;
        } finally {
            connection.disconnect();
        }
    }

    private static List<URI> distributionPoints(X509Certificate certificate) throws Exception {
        byte[] extension = certificate.getExtensionValue(Extension.cRLDistributionPoints.getId());
        if (extension == null) {
            return List.of();
        }
        CRLDistPoint points = CRLDistPoint.getInstance(JcaX509ExtensionUtils.parseExtensionValue(extension));
        List<URI> uris = new ArrayList<>();
        for (DistributionPoint point : points.getDistributionPoints()) {
            DistributionPointName name = point.getDistributionPoint();
            if (name == null || name.getType() != DistributionPointName.FULL_NAME) continue;
            for (GeneralName generalName :
                    GeneralNames.getInstance(name.getName()).getNames()) {
                if (generalName.getTagNo() == GeneralName.uniformResourceIdentifier) {
                    uris.add(URI.create(generalName.getName().toString()));
                }
            }
        }
        return uris;
    }

    private record CachedCrl(X509CRL crl, long expiresAtMillis) {}

    static void clearCache() {
        CACHE.clear();
    }
}
