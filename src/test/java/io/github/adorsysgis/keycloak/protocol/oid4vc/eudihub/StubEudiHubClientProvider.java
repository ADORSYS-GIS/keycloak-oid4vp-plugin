package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.apache.http.HttpStatus.SC_BAD_REQUEST;
import static org.apache.http.HttpStatus.SC_CONFLICT;
import static org.apache.http.HttpStatus.SC_OK;
import static org.apache.http.HttpStatus.SC_SERVICE_UNAVAILABLE;

import io.github.adorsysgis.keycloak.protocol.oid4vc.crypto.ExtendedCertificateUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.crypto.TestCryptoUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificateCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificatePage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificateStatus;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationDetails;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationPage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationSummary;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.ProblemDetail;
import java.io.IOException;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.keycloak.common.util.CertificateUtils;
import org.keycloak.util.JsonSerialization;

/** In-process stub for the Hub API; it does not open a port or start a server. */
final class StubEudiHubClientProvider implements EudiHubClientProvider {

    static final String TOKEN_PASSTHROUGH_TOKEN = "organizations-token-passthrough";
    private static final String ORGANIZATION_OPTIONS_TOKEN_PREFIX = "organizations-options-";
    private static final String CREATE_TOKEN_PREFIX = "create-";
    private static final String DUPLICATE_TOKEN_PREFIX = "duplicate-";
    private static final String DUPLICATE_NO_MATCH_TOKEN_PREFIX = "duplicate-no-match-";
    private static final String DUPLICATE_REVOKED_TOKEN_PREFIX = "duplicate-revoked-";
    private static final String DUPLICATE_EXPIRED_TOKEN_PREFIX = "duplicate-expired-";
    private static final String DUPLICATE_MALFORMED_TOKEN_PREFIX = "duplicate-malformed-";
    private static final String MISMATCHED_CERTIFICATE_TOKEN_PREFIX = "mismatched-certificate-";
    private static final String MALFORMED_CERTIFICATE_TOKEN_PREFIX = "malformed-certificate-";
    private static final String UPSTREAM_CLIENT_FAILURE_TOKEN_PREFIX = "upstream-client-failure-";
    private static final String UPSTREAM_FAILURE_TOKEN_PREFIX = "upstream-failure-";
    private static final String ORGANIZATION_ID = "stub-organization";
    private static final String EXISTING_CERTIFICATE_ID = "existing-certificate";
    private static final String ISSUED_CERTIFICATE_ID = "issued-certificate";

    private static final Map<String, byte[]> certificatesByToken = new ConcurrentHashMap<>();

    @Override
    public JsonResponse get(String token, URI uri) throws IOException {
        String path = uri.getPath();
        if (path.endsWith("/v1/me")) {
            return json(new OrganizationPage(List.of(new OrganizationSummary(
                    ORGANIZATION_ID, token.equals(TOKEN_PASSTHROUGH_TOKEN) ? token : "Stub Org"))));
        }
        if (path.endsWith("/organizations/" + ORGANIZATION_ID)) {
            List<String> supportUris = token.equals(TOKEN_PASSTHROUGH_TOKEN)
                    ? List.of("https://support.example.test/token/" + token)
                    : token.startsWith(ORGANIZATION_OPTIONS_TOKEN_PREFIX)
                            ? List.of("https://support.example.test", "https://support-alt.example.test")
                            : List.of("https://support.example.test");
            return json(new OrganizationDetails(
                    ORGANIZATION_ID,
                    "Stub Org",
                    null,
                    List.of(),
                    null,
                    new OrganizationDetails.ContactInformation(supportUris, List.of()),
                    List.of("sandbox", "live")));
        }
        if (path.endsWith("/access-certificates")) {
            return json(certificatePage(token));
        }
        throw new IllegalArgumentException("Unexpected EUDI Hub stub GET: " + uri);
    }

    @Override
    public JsonResponse post(String token, URI uri, Object body) throws IOException {
        if (!(body instanceof AccessCertificateCreationRequest request)) {
            throw new IllegalArgumentException("Unexpected EUDI Hub stub POST body: " + body);
        }
        if (token.startsWith(UPSTREAM_CLIENT_FAILURE_TOKEN_PREFIX)) {
            return hubError(SC_BAD_REQUEST, "Stub Hub rejected request");
        }
        if (token.startsWith(UPSTREAM_FAILURE_TOKEN_PREFIX)) {
            return hubError(SC_SERVICE_UNAVAILABLE, "Stub Hub unavailable");
        }
        if (token.startsWith(DUPLICATE_NO_MATCH_TOKEN_PREFIX)) {
            return hubError(SC_CONFLICT, "The Hub already has a certificate for this key");
        }

        byte[] certificate = certificateForSigningRequest(request.csr());
        if (token.startsWith(DUPLICATE_TOKEN_PREFIX)) {
            certificatesByToken.put(token, certificate);
            return hubError(SC_CONFLICT, "The Hub already has a certificate for this key");
        }
        if (token.startsWith(MISMATCHED_CERTIFICATE_TOKEN_PREFIX)) {
            certificatesByToken.put(token, certificateForOtherKey());
            return json(issuedCertificate(request));
        }
        if (token.startsWith(MALFORMED_CERTIFICATE_TOKEN_PREFIX)) {
            certificatesByToken.put(token, new byte[] {0x30, 0x00});
            return json(issuedCertificate(request));
        }
        if (token.startsWith(CREATE_TOKEN_PREFIX)) {
            certificatesByToken.put(token, certificate);
            return json(issuedCertificate(request));
        }
        throw new IllegalArgumentException("Unknown EUDI Hub stub scenario token");
    }

    @Override
    public DownloadResponse download(String token, URI uri, int maxBytes) {
        String certificateId =
                token.startsWith(DUPLICATE_TOKEN_PREFIX) ? EXISTING_CERTIFICATE_ID : ISSUED_CERTIFICATE_ID;
        if (!uri.getPath().endsWith("/" + certificateId + "/download")) {
            throw new IllegalArgumentException("Unexpected EUDI Hub stub download URI: " + uri);
        }
        byte[] certificate = certificatesByToken.get(token);
        if (certificate == null) {
            throw new IllegalStateException("No certificate has been issued for this stub token");
        }
        if (token.startsWith(DUPLICATE_MALFORMED_TOKEN_PREFIX)) {
            return new DownloadResponse(SC_OK, new byte[] {0x30, 0x00});
        }
        return new DownloadResponse(SC_OK, certificate);
    }

    @Override
    public void close() {}

    private static JsonResponse json(Object body) throws IOException {
        return new JsonResponse(SC_OK, JsonSerialization.mapper.writeValueAsString(body));
    }

    private static JsonResponse hubError(int status, String detail) throws IOException {
        return new JsonResponse(status, JsonSerialization.mapper.writeValueAsString(new ProblemDetail(detail, null)));
    }

    private static AccessCertificatePage certificatePage(String token) {
        if (!token.startsWith(DUPLICATE_TOKEN_PREFIX) || token.startsWith(DUPLICATE_NO_MATCH_TOKEN_PREFIX)) {
            return new AccessCertificatePage(List.of());
        }
        return new AccessCertificatePage(List.of(new AccessCertificate(
                EXISTING_CERTIFICATE_ID,
                "Existing Stub Certificate",
                duplicateCertificateStatus(token),
                "sandbox",
                null)));
    }

    private static AccessCertificateStatus duplicateCertificateStatus(String token) {
        if (token.startsWith(DUPLICATE_REVOKED_TOKEN_PREFIX)) {
            return AccessCertificateStatus.REVOKED;
        }
        if (token.startsWith(DUPLICATE_EXPIRED_TOKEN_PREFIX)) {
            return AccessCertificateStatus.EXPIRED;
        }
        return AccessCertificateStatus.VALID;
    }

    private static AccessCertificate issuedCertificate(AccessCertificateCreationRequest request) {
        return new AccessCertificate(
                ISSUED_CERTIFICATE_ID, request.name(), AccessCertificateStatus.VALID, request.environment(), null);
    }

    private static byte[] certificateForOtherKey() {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
            keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair otherKeyPair = keyPairGenerator.generateKeyPair();
            return CertificateUtils.generateV1SelfSignedCertificate(otherKeyPair, "Other Access Certificate")
                    .getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("Could not create a mismatched certificate for the EUDI Hub stub", e);
        }
    }

    private static byte[] certificateForSigningRequest(String csrPem) {
        try {
            PublicKey subjectPublicKey = TestCryptoUtils.csrPublicKey(TestCryptoUtils.parseCsr(csrPem));

            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
            keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair issuerKeyPair = keyPairGenerator.generateKeyPair();
            X509Certificate issuerCertificate =
                    CertificateUtils.generateV1SelfSignedCertificate(issuerKeyPair, "Stub EUDI Hub CA");
            return ExtendedCertificateUtils.generateV3Certificate(
                            issuerKeyPair.getPrivate(),
                            issuerCertificate,
                            subjectPublicKey,
                            "Stub Access Certificate",
                            List.of())
                    .getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("Could not create a certificate for the EUDI Hub stub", e);
        }
    }
}
