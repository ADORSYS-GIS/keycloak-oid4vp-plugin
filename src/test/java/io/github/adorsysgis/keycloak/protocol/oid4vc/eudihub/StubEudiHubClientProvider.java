package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.apache.http.HttpStatus.SC_BAD_REQUEST;
import static org.apache.http.HttpStatus.SC_CONFLICT;
import static org.apache.http.HttpStatus.SC_INTERNAL_SERVER_ERROR;
import static org.apache.http.HttpStatus.SC_OK;
import static org.apache.http.HttpStatus.SC_SERVICE_UNAVAILABLE;

import io.github.adorsysgis.keycloak.protocol.oid4vc.crypto.ExtendedCertificateUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.crypto.TestCryptoUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificateCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificatePage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CertificateStatus;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialIssuance;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialIssuanceCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialIssuancePage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialRequestCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialRequestPage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.HubCredential;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.Identifier;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.LocalizedText;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationDetails;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationPage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationSummary;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.ProblemDetail;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificateCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificatePage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificateType;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.ServiceDescription;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.spec.SecretKeySpec;
import org.keycloak.VCFormat;
import org.keycloak.common.util.CertificateUtils;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.MacSignatureSignerContext;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.util.JsonSerialization;

/** In-process stub for the Hub API; it does not open a port or start a server. */
@SuppressWarnings("SameParameterValue")
final class StubEudiHubClientProvider implements EudiHubClientProvider {

    public static final String TOKEN_PASSTHROUGH_TOKEN = "organizations-token-passthrough";

    private static final int REGISTRATION_CERTIFICATE_VALIDITY_YEARS = 10;
    private static final String REGISTRATION_CERTIFICATE_SIGNING_KEY = "stub-registration-certificate-signing-key";

    public static final String ORGANIZATION_OPTIONS_TOKEN_PREFIX = "organizations-options-";
    public static final String CREATE_TOKEN_PREFIX = "create-";
    public static final String DUPLICATE_TOKEN_PREFIX = "duplicate-";
    public static final String DUPLICATE_NO_MATCH_TOKEN_PREFIX = "duplicate-no-match-";
    public static final String DUPLICATE_REVOKED_TOKEN_PREFIX = "duplicate-revoked-";
    public static final String DUPLICATE_EXPIRED_TOKEN_PREFIX = "duplicate-expired-";
    public static final String DUPLICATE_MALFORMED_TOKEN_PREFIX = "duplicate-malformed-";
    public static final String MISMATCHED_CERTIFICATE_TOKEN_PREFIX = "mismatched-certificate-";
    public static final String MALFORMED_CERTIFICATE_TOKEN_PREFIX = "malformed-certificate-";
    public static final String UPSTREAM_CLIENT_FAILURE_TOKEN_PREFIX = "upstream-client-failure-";
    public static final String UPSTREAM_FAILURE_TOKEN_PREFIX = "upstream-failure-";
    public static final String REGISTRATION_REUSE_TOKEN_PREFIX = "registration-reuse-";
    public static final String REGISTRATION_REVOKED_TOKEN_PREFIX = "registration-revoked-";
    public static final String REGISTRATION_EXPIRED_TOKEN_PREFIX = "registration-expired-";
    public static final String REGISTRATION_ISSUANCE_REUSE_TOKEN_PREFIX = "registration-issuance-reuse-";
    public static final String REGISTRATION_UPSTREAM_FAILURE_TOKEN_PREFIX = "registration-upstream-failure-";
    public static final String REGISTRATION_MALFORMED_CERTIFICATE_TOKEN_PREFIX = "registration-malformed-certificate-";
    public static final String REGISTRATION_MALFORMED_EXISTING_CERTIFICATE_TOKEN_PREFIX =
            "registration-malformed-existing-certificate-";
    public static final String REGISTRATION_NEWEST_TOKEN_PREFIX = "registration-newest-";
    public static final String REGISTRATION_CLAIMS_MISMATCH_TOKEN_PREFIX = "registration-claims-mismatch-";
    public static final String REGISTRATION_MISMATCHED_CERTIFICATE_TOKEN_PREFIX =
            "registration-mismatched-certificate-";
    public static final String REGISTRATION_ISSUANCE_MISMATCHED_CERTIFICATE_TOKEN_PREFIX =
            "registration-issuance-mismatched-certificate-";
    public static final String REGISTRATION_ISSUANCE_PARTIAL_TOKEN_PREFIX = "registration-issuance-partial-";
    public static final String REGISTRATION_ISSUANCE_REVOKED_TOKEN_PREFIX = "registration-issuance-revoked-";
    public static final String REGISTRATION_ISSUANCE_EXPIRED_TOKEN_PREFIX = "registration-issuance-expired-";
    public static final String REGISTRATION_IDEMPOTENT_TOKEN_PREFIX = "registration-idempotent-";
    public static final String REGISTRATION_ISSUANCE_IDEMPOTENT_TOKEN_PREFIX = "registration-issuance-idempotent-";
    public static final String REGISTRATION_DOWNLOAD_FAILURE_TOKEN_PREFIX = "registration-download-failure-";
    public static final String REGISTRATION_EMPTY_DOWNLOAD_TOKEN_PREFIX = "registration-empty-download-";
    public static final String REGISTRATION_OVERSIZED_DOWNLOAD_TOKEN_PREFIX = "registration-oversized-download-";
    private static final String ORGANIZATION_ID = "stub-organization";
    private static final String EXISTING_CERTIFICATE_ID = "existing-certificate";
    private static final String ISSUED_CERTIFICATE_ID = "issued-certificate";
    private static final String EXISTING_CREDENTIAL_REQUEST_ID = "existing-credential-request";
    private static final String CREATED_CREDENTIAL_REQUEST_ID = "created-credential-request";
    private static final String EXISTING_CREDENTIAL_ISSUANCE_ID = "existing-credential-issuance";
    private static final String CREATED_CREDENTIAL_ISSUANCE_ID_PREFIX = "created-credential-issuance-";
    private static final String EXISTING_REGISTRATION_CERTIFICATE_ID = "existing-registration-certificate";
    private static final String EXISTING_ISSUANCE_REGISTRATION_CERTIFICATE_ID =
            "existing-issuance-registration-certificate";
    private static final String EXISTING_INVALID_REGISTRATION_CERTIFICATE_ID =
            "existing-invalid-registration-certificate";
    private static final String CREATED_REGISTRATION_CERTIFICATE_ID = "created-registration-certificate";
    private static final String EXISTING_CREDENTIAL_ISSUANCE_TYPE = "urn:eudi:pid:de:1";

    private static final Map<String, byte[]> certificatesByToken = new ConcurrentHashMap<>();
    private static final Map<String, AtomicInteger> issuanceCountersByToken = new ConcurrentHashMap<>();
    private static final Map<String, List<CredentialRequest>> createdCredentialRequestsByToken =
            new ConcurrentHashMap<>();
    private static final Map<String, List<CredentialIssuance>> createdCredentialIssuancesByToken =
            new ConcurrentHashMap<>();
    private static final Map<String, List<RegistrationCertificate>> createdRegistrationCertificatesByToken =
            new ConcurrentHashMap<>();

    @Override
    public JsonResponse get(String token, URI uri) throws IOException {
        if (token.startsWith(REGISTRATION_UPSTREAM_FAILURE_TOKEN_PREFIX)) {
            return hubError(SC_SERVICE_UNAVAILABLE, "Stub Hub unavailable");
        }

        String path = uri.getPath();
        if (path.endsWith("/v1/me")) {
            return json(new OrganizationPage(List.of(organizationSummary(token))));
        }
        if (path.endsWith("/organizations/" + ORGANIZATION_ID)) {
            return json(organizationDetails(token));
        }
        if (path.endsWith("/access-certificates")) {
            return json(certificatePage(token));
        }
        if (path.endsWith("/credential-requests")) {
            return json(new CredentialRequestPage(credentialRequestsFor(token)));
        }
        if (path.endsWith("/credential-issuances")) {
            return json(new CredentialIssuancePage(credentialIssuancesFor(token)));
        }
        if (path.endsWith("/registration-certificates")) {
            return json(new RegistrationCertificatePage(registrationCertificatesFor(token)));
        }
        throw new IllegalArgumentException("Unexpected EUDI Hub stub GET: " + uri);
    }

    @Override
    public JsonResponse post(String token, URI uri, Object body) throws IOException {
        if (body
                instanceof
                CredentialRequestCreationRequest(
                        String name,
                        List<LocalizedText> purpose,
                        List<HubCredential> credentials,
                        String privacyPolicy,
                        List<String> environments)) {
            CredentialRequest created = new CredentialRequest(
                    CREATED_CREDENTIAL_REQUEST_ID, name, purpose, credentials, privacyPolicy, environments);
            if (token.startsWith(REGISTRATION_IDEMPOTENT_TOKEN_PREFIX)) {
                createdCredentialRequestsByToken
                        .computeIfAbsent(token, ignored -> new CopyOnWriteArrayList<>())
                        .add(created);
            }
            return json(created);
        }

        if (body
                instanceof
                CredentialIssuanceCreationRequest(String name, HubCredential credential, List<String> environments)) {
            int index = issuanceCountersByToken
                    .computeIfAbsent(token, ignored -> new AtomicInteger())
                    .incrementAndGet();
            CredentialIssuance created = new CredentialIssuance(
                    CREATED_CREDENTIAL_ISSUANCE_ID_PREFIX + index, name, credential, environments);
            if (token.startsWith(REGISTRATION_ISSUANCE_IDEMPOTENT_TOKEN_PREFIX)) {
                createdCredentialIssuancesByToken
                        .computeIfAbsent(token, ignored -> new CopyOnWriteArrayList<>())
                        .add(created);
            }
            return json(created);
        }

        if (body instanceof RegistrationCertificateCreationRequest request) {
            RegistrationCertificate created = new RegistrationCertificate(
                    CREATED_REGISTRATION_CERTIFICATE_ID,
                    request.name(),
                    CertificateStatus.VALID,
                    request.type(),
                    request.environment(),
                    null,
                    null,
                    registrationCertificateExpiration(),
                    request.credentialRequestId(),
                    request.credentialIssuanceIds());
            if (isStatefulRegistrationToken(token)) {
                createdRegistrationCertificatesByToken
                        .computeIfAbsent(token, ignored -> new CopyOnWriteArrayList<>())
                        .add(created);
            }
            return json(created);
        }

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
        String path = uri.getPath();
        if (path.contains("/registration-certificates/") && path.endsWith("/download")) {
            if (token.startsWith(REGISTRATION_MALFORMED_CERTIFICATE_TOKEN_PREFIX)
                    || token.startsWith(REGISTRATION_MALFORMED_EXISTING_CERTIFICATE_TOKEN_PREFIX)) {
                return new DownloadResponse(SC_OK, "not-a-jwt".getBytes(StandardCharsets.UTF_8));
            }
            if (token.startsWith(REGISTRATION_EMPTY_DOWNLOAD_TOKEN_PREFIX)) {
                return new DownloadResponse(SC_OK, null);
            }
            if (token.startsWith(REGISTRATION_OVERSIZED_DOWNLOAD_TOKEN_PREFIX)) {
                return new DownloadResponse(
                        SC_OK, new byte[EudiHubService.HubClient.MAX_CERTIFICATE_RESPONSE_BYTES + 1]);
            }
            if (token.startsWith(REGISTRATION_DOWNLOAD_FAILURE_TOKEN_PREFIX)) {
                return new DownloadResponse(SC_INTERNAL_SERVER_ERROR, problemDetailBytes("Stub Hub download failed"));
            }
            String certificateId = path.substring(
                    path.lastIndexOf("/registration-certificates/") + "/registration-certificates/".length(),
                    path.length() - "/download".length());
            return new DownloadResponse(
                    SC_OK, registrationCertificateJwt(certificateId).getBytes(StandardCharsets.UTF_8));
        }

        String certificateId =
                token.startsWith(DUPLICATE_TOKEN_PREFIX) ? EXISTING_CERTIFICATE_ID : ISSUED_CERTIFICATE_ID;
        if (!path.endsWith("/" + certificateId + "/download")) {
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

    private static boolean isStatefulRegistrationToken(String token) {
        return token.startsWith(REGISTRATION_IDEMPOTENT_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_ISSUANCE_IDEMPOTENT_TOKEN_PREFIX);
    }

    private static byte[] problemDetailBytes(String detail) {
        try {
            return JsonSerialization.mapper.writeValueAsBytes(new ProblemDetail(detail, null));
        } catch (IOException e) {
            throw new IllegalStateException("Could not serialize a stub Hub problem detail", e);
        }
    }

    private static Instant registrationCertificateExpiration() {
        return ZonedDateTime.now(ZoneOffset.UTC)
                .plusYears(REGISTRATION_CERTIFICATE_VALIDITY_YEARS)
                .toInstant();
    }

    /** Returns the compact JWT the stub serves for a registration certificate with this ID. */
    private static String registrationCertificateJwt(String certificateId) {
        JsonWebToken token = new JsonWebToken()
                .id(certificateId)
                .issuedNow()
                .exp(registrationCertificateExpiration().getEpochSecond());
        KeyWrapper signingKey = new KeyWrapper();
        signingKey.setAlgorithm("HS256");
        signingKey.setSecretKey(
                new SecretKeySpec(REGISTRATION_CERTIFICATE_SIGNING_KEY.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return new JWSBuilder().type("JWT").jsonContent(token).sign(new MacSignatureSignerContext(signingKey));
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

    private static List<CredentialRequest> credentialRequestsFor(String token) {
        if (token.startsWith(REGISTRATION_IDEMPOTENT_TOKEN_PREFIX)) {
            return createdCredentialRequestsByToken.getOrDefault(token, List.of());
        }
        if (token.startsWith(REGISTRATION_CLAIMS_MISMATCH_TOKEN_PREFIX)) {
            return List.of(new CredentialRequest(
                    EXISTING_CREDENTIAL_REQUEST_ID,
                    "Existing Stub Credential Request With Other Claims",
                    List.of(),
                    List.of(new HubCredential(
                            VCFormat.SD_JWT_VC,
                            "https://credentials.example.com/identity_credential",
                            List.of(new HubCredential.Claim(List.of("sub"))))),
                    "https://example.test/privacy",
                    List.of("sandbox")));
        }
        if (token.startsWith(REGISTRATION_REUSE_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_NEWEST_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_MALFORMED_EXISTING_CERTIFICATE_TOKEN_PREFIX)) {
            return List.of(new CredentialRequest(
                    EXISTING_CREDENTIAL_REQUEST_ID,
                    "Existing Stub Credential Request",
                    List.of(),
                    List.of(new HubCredential(
                            VCFormat.SD_JWT_VC,
                            "https://credentials.example.com/identity_credential",
                            List.of(
                                    new HubCredential.Claim(List.of("sub")),
                                    new HubCredential.Claim(List.of("username"))))),
                    "https://example.test/privacy",
                    List.of("sandbox")));
        }
        return List.of();
    }

    private static List<CredentialIssuance> credentialIssuancesFor(String token) {
        if (token.startsWith(REGISTRATION_ISSUANCE_IDEMPOTENT_TOKEN_PREFIX)) {
            return createdCredentialIssuancesByToken.getOrDefault(token, List.of());
        }
        if (token.startsWith(REGISTRATION_ISSUANCE_PARTIAL_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_ISSUANCE_REUSE_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_ISSUANCE_REVOKED_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_ISSUANCE_EXPIRED_TOKEN_PREFIX)) {
            return List.of(new CredentialIssuance(
                    EXISTING_CREDENTIAL_ISSUANCE_ID,
                    "Existing Stub Issuance",
                    new HubCredential(VCFormat.SD_JWT_VC, EXISTING_CREDENTIAL_ISSUANCE_TYPE, null),
                    List.of("sandbox")));
        }
        return List.of();
    }

    private static List<RegistrationCertificate> registrationCertificatesFor(String token) {
        if (isStatefulRegistrationToken(token)) {
            return createdRegistrationCertificatesByToken.getOrDefault(token, List.of());
        }
        if (token.startsWith(REGISTRATION_NEWEST_TOKEN_PREFIX)) {
            return List.of(
                    registrationCertificate(
                            "older-registration-certificate",
                            "Older Registration Certificate",
                            CertificateStatus.VALID,
                            RegistrationCertificateType.CREDENTIAL_REQUEST,
                            registrationCertificateExpiration().minusSeconds(86400L),
                            EXISTING_CREDENTIAL_REQUEST_ID,
                            null),
                    registrationCertificate(
                            "newer-registration-certificate",
                            "Newer Registration Certificate",
                            CertificateStatus.VALID,
                            RegistrationCertificateType.CREDENTIAL_REQUEST,
                            registrationCertificateExpiration().plusSeconds(86400L),
                            EXISTING_CREDENTIAL_REQUEST_ID,
                            null));
        }
        if (token.startsWith(REGISTRATION_REUSE_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_MALFORMED_EXISTING_CERTIFICATE_TOKEN_PREFIX)) {
            return List.of(registrationCertificate(
                    EXISTING_REGISTRATION_CERTIFICATE_ID,
                    "Existing Stub Registration Certificate",
                    CertificateStatus.VALID,
                    RegistrationCertificateType.CREDENTIAL_REQUEST,
                    registrationCertificateExpiration(),
                    EXISTING_CREDENTIAL_REQUEST_ID,
                    null));
        }
        if (token.startsWith(REGISTRATION_MISMATCHED_CERTIFICATE_TOKEN_PREFIX)) {
            return List.of(registrationCertificate(
                    "mismatched-registration-certificate",
                    "Mismatched Credential Request Certificate",
                    CertificateStatus.VALID,
                    RegistrationCertificateType.CREDENTIAL_REQUEST,
                    registrationCertificateExpiration(),
                    "other-credential-request",
                    null));
        }
        if (token.startsWith(REGISTRATION_ISSUANCE_MISMATCHED_CERTIFICATE_TOKEN_PREFIX)) {
            return List.of(registrationCertificate(
                    "mismatched-issuance-registration-certificate",
                    "Mismatched Issuance Certificate",
                    CertificateStatus.VALID,
                    RegistrationCertificateType.CREDENTIAL_ISSUANCE,
                    registrationCertificateExpiration(),
                    null,
                    List.of("other-credential-issuance")));
        }
        if (token.startsWith(REGISTRATION_ISSUANCE_REUSE_TOKEN_PREFIX)) {
            return List.of(registrationCertificate(
                    EXISTING_ISSUANCE_REGISTRATION_CERTIFICATE_ID,
                    "Existing Stub Issuance Certificate",
                    CertificateStatus.VALID,
                    RegistrationCertificateType.CREDENTIAL_ISSUANCE,
                    registrationCertificateExpiration(),
                    null,
                    List.of(EXISTING_CREDENTIAL_ISSUANCE_ID)));
        }
        if (token.startsWith(REGISTRATION_ISSUANCE_REVOKED_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_ISSUANCE_EXPIRED_TOKEN_PREFIX)) {
            CertificateStatus status = token.startsWith(REGISTRATION_ISSUANCE_REVOKED_TOKEN_PREFIX)
                    ? CertificateStatus.REVOKED
                    : CertificateStatus.EXPIRED;
            return List.of(registrationCertificate(
                    "existing-invalid-issuance-registration-certificate",
                    "Invalid Existing Issuance Certificate",
                    status,
                    RegistrationCertificateType.CREDENTIAL_ISSUANCE,
                    registrationCertificateExpiration(),
                    null,
                    List.of(EXISTING_CREDENTIAL_ISSUANCE_ID)));
        }
        if (token.startsWith(REGISTRATION_REVOKED_TOKEN_PREFIX)
                || token.startsWith(REGISTRATION_EXPIRED_TOKEN_PREFIX)) {
            CertificateStatus status = token.startsWith(REGISTRATION_REVOKED_TOKEN_PREFIX)
                    ? CertificateStatus.REVOKED
                    : CertificateStatus.EXPIRED;
            return List.of(registrationCertificate(
                    EXISTING_INVALID_REGISTRATION_CERTIFICATE_ID,
                    "Invalid Existing Registration Certificate",
                    status,
                    RegistrationCertificateType.CREDENTIAL_REQUEST,
                    registrationCertificateExpiration(),
                    CREATED_CREDENTIAL_REQUEST_ID,
                    null));
        }
        return List.of();
    }

    private static RegistrationCertificate registrationCertificate(
            String id,
            String name,
            CertificateStatus status,
            RegistrationCertificateType type,
            Instant expirationDate,
            String credentialRequestId,
            List<String> credentialIssuanceIds) {
        return new RegistrationCertificate(
                id,
                name,
                status,
                type,
                "sandbox",
                null,
                null,
                expirationDate,
                credentialRequestId,
                credentialIssuanceIds);
    }

    private static CertificateStatus duplicateCertificateStatus(String token) {
        if (token.startsWith(DUPLICATE_REVOKED_TOKEN_PREFIX)) {
            return CertificateStatus.REVOKED;
        }
        if (token.startsWith(DUPLICATE_EXPIRED_TOKEN_PREFIX)) {
            return CertificateStatus.EXPIRED;
        }
        return CertificateStatus.VALID;
    }

    private static AccessCertificate issuedCertificate(AccessCertificateCreationRequest request) {
        return new AccessCertificate(
                ISSUED_CERTIFICATE_ID, request.name(), CertificateStatus.VALID, request.environment(), null);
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

    /** Returns the stub organization summary served for the given portal token. */
    public static OrganizationSummary organizationSummary(String token) {
        return new OrganizationSummary(ORGANIZATION_ID, token.equals(TOKEN_PASSTHROUGH_TOKEN) ? token : "Stub Org");
    }

    /** Returns the stub organization details served for the given portal token. */
    public static OrganizationDetails organizationDetails(String token) {
        List<String> supportUris = token.equals(TOKEN_PASSTHROUGH_TOKEN)
                ? List.of("https://support.example.test/token/" + token)
                : token.startsWith(ORGANIZATION_OPTIONS_TOKEN_PREFIX)
                        ? List.of("https://support.example.test", "https://support-alt.example.test")
                        : List.of("https://support.example.test");
        return new OrganizationDetails(
                ORGANIZATION_ID,
                "Stub Org",
                null,
                List.of(
                        new ServiceDescription(
                                "Stub Service",
                                List.of(
                                        new LocalizedText("de", "Stub-Dienst"),
                                        new LocalizedText("en", "Stub Service"))),
                        new ServiceDescription(
                                "Stub Alternate Service",
                                List.of(
                                        new LocalizedText("de", "Stub Ersatzdienst"),
                                        new LocalizedText("en", "Stub alternate service")))),
                new OrganizationDetails.LegalInformation(
                        List.of(
                                new Identifier("urn:example:lei", "STUB-LEI-1"),
                                new Identifier("urn:example:vat", "STUB-VAT-2")),
                        List.of("https://support.example.test/privacy", "https://support.example.test/privacy-alt")),
                new OrganizationDetails.ContactInformation(
                        supportUris,
                        List.of("https://support.example.test/info", "https://support.example.test/info-alt")),
                List.of("sandbox", "live"));
    }
}
