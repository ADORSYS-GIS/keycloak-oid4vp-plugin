package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.apache.http.HttpStatus.SC_BAD_GATEWAY;
import static org.apache.http.HttpStatus.SC_CONFLICT;
import static org.apache.http.HttpStatus.SC_INTERNAL_SERVER_ERROR;
import static org.apache.http.HttpStatus.SC_MULTIPLE_CHOICES;
import static org.apache.http.HttpStatus.SC_OK;

import io.github.adorsysgis.keycloak.protocol.oid4vc.crypto.ExtendedCertificateUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.EudiHubClientProvider.DownloadResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.EudiHubClientProvider.JsonResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.AccessCertificateResult;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Environment;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.ExistingCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.IssuedRegistrationCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Organization;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationCertificateRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationCertificateResult;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationKind;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationMetadata;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationTarget;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.ResolvedCredentialRequest;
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
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.LocalizedText;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationDetails;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationPage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationSummary;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.ProblemDetail;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificateCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificatePage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificateType;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.VerifierDiscoveryService;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.trust.CertificateUtil;
import jakarta.ws.rs.WebApplicationException;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jboss.logging.Logger;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.util.JsonSerialization;
import org.keycloak.utils.StringUtil;

/**
 * Client for the Organization API of the German EUDI Hub.
 *
 * <p>Obtains access and registration certificates and delegates storing them in the realm to
 * {@link EudiHubRealmConfigurator}. Every call takes the portal access token of the user and uses
 * it for that request only. The token is never stored or logged.
 */
public class EudiHubService {

    private static final Logger logger = Logger.getLogger(EudiHubService.class);

    /** Organization API of the production EUDI Hub. */
    static final String DEFAULT_BASE_URL = "https://api.eudi-hub.gov.de/org-management";

    private final KeycloakSession session;
    private final HubClient hub;
    private final ExistingAccessCertificateFinder existingAccessCertificateFinder;
    private final EudiHubRealmConfigurator realmConfigurator;
    private final EudiHubUris uris;

    public EudiHubService(KeycloakSession session) {
        this(session, DEFAULT_BASE_URL);
    }

    EudiHubService(KeycloakSession session, String baseUrl) {
        this.session = session;
        RealmModel realm = session.getContext().getRealm();
        this.hub = new HubClient(session.getProvider(EudiHubClientProvider.class));
        this.existingAccessCertificateFinder =
                new ExistingAccessCertificateFinder(this::listAccessCertificates, this::downloadAccessCertificate);
        this.realmConfigurator = new EudiHubRealmConfigurator(realm);
        this.uris = new EudiHubUris(baseUrl);
    }

    EudiHubRealmConfigurator realmConfigurator() {
        return realmConfigurator;
    }

    /**
     * Returns the organizations the token's user is assigned to, together with the environment and
     * support URIs the certificate request needs.
     */
    public List<Organization> listOrganizations(String token) {
        String portalToken = Objects.requireNonNull(token, "The portal access token is required.");
        OrganizationPage page = hub.get(portalToken, uris.currentUserOrganizations(), OrganizationPage.class);

        List<Organization> result = new ArrayList<>();
        for (OrganizationSummary entry : page.organizations()) {
            String organizationId = entry.id();
            OrganizationDetails details = getDetails(portalToken, organizationId);
            result.add(new Organization(
                    organizationId,
                    entry.name(),
                    OrganizationDetailsMapper.environmentOptions(details),
                    OrganizationDetailsMapper.supportUris(details),
                    OrganizationDetailsMapper.identifiers(details),
                    OrganizationDetailsMapper.serviceDescriptions(details),
                    OrganizationDetailsMapper.privacyPolicyUris(details),
                    OrganizationDetailsMapper.infoUris(details)));
        }
        return List.copyOf(result);
    }

    /**
     * Requests an access certificate from the EUDI Hub for the realm's OpenID4VP signing key.
     *
     * <p>The CSR is created for the public key of the signing key and signed by its private key, so
     * the private key never leaves Keycloak. The issued certificate is returned as base64 DER, the
     * form the OpenID4VP authenticator expects.
     */
    public AccessCertificateResult requestAccessCertificate(
            String token, String organizationId, String environment, String supportUri, String name) {
        String portalToken = Objects.requireNonNull(token, "The portal access token is required.");
        String certificateName = StringUtil.isBlank(name) ? "Access Certificate" : name.trim();
        KeyWrapper signingKey = getSigningKey();
        String csr = createCertificateSigningRequest(signingKey, certificateName);

        AccessCertificate created;
        try {
            created = hub.post(
                    portalToken,
                    uris.accessCertificates(organizationId),
                    new AccessCertificateCreationRequest(certificateName, csr, environment, supportUri),
                    AccessCertificate.class);
        } catch (WebApplicationException e) {
            if (e.getResponse().getStatus() != SC_CONFLICT) {
                throw e;
            }

            logger.debug("The EUDI Hub rejected the certificate request; checking for an existing certificate.", e);

            // The EUDI Hub issues one certificate per key. When the current
            // OpenID4VP signing key already has one, retrieve that certificate
            // instead of failing the request.
            Optional<ExistingCertificate> recovered =
                    existingAccessCertificateFinder.find(portalToken, organizationId, environment, signingKey);
            if (recovered.isEmpty()) {
                throw e;
            }

            ExistingCertificate existing = recovered.get();
            CertificateStatus status = existing.certificate().status();
            if (status != CertificateStatus.VALID) {
                throw EudiHubErrors.exception(
                        SC_CONFLICT,
                        "The EUDI Hub already has a certificate for the current OpenID4VP signing key that is not valid (status: %s); rotate the signing key and request again."
                                .formatted(status == null ? null : status.value()));
            }

            logger.infof(
                    "Reusing the access certificate the EUDI Hub already issued for the OpenID4VP signing key (%s)",
                    signingKey.getKid());
            return toAccessCertificateResult(
                    existing.der(), existing.certificate().name(), signingKey);
        }

        if (created == null || StringUtil.isBlank(created.id())) {
            throw EudiHubErrors.exception(SC_BAD_GATEWAY, "The EUDI Hub returned an access certificate without an ID.");
        }
        byte[] certificate = hub.download(portalToken, uris.accessCertificateDownload(organizationId, created.id()));
        return toAccessCertificateResult(certificate, created.name(), signingKey);
    }

    /**
     * Registers or reuses the EUDI Hub credential request or credential issuances for the selected
     * target, obtains a matching registration certificate and configures it in the realm.
     */
    public RegistrationCertificateResult requestRegistrationCertificate(
            RegistrationCertificateRequest request, RegistrationTarget target) {
        String portalToken = Objects.requireNonNull(request.token(), "The portal access token is required.");
        if (StringUtil.isBlank(request.organizationId())) {
            throw new IllegalArgumentException("The organization ID is required.");
        }

        String organizationId = request.organizationId().trim();
        String environment = hubEnvironment(request.environment());
        RegistrationKind kind = target.kind();
        List<HubCredential> credentials = RegistrationCredentials.fromRequest(request.credentials());
        RegistrationMetadata metadata = registrationMetadata(request, target);

        if (kind == RegistrationKind.PRESENTATION) {
            ResolvedCredentialRequest credentialRequest =
                    findOrCreateCredentialRequest(portalToken, organizationId, environment, credentials, metadata);
            IssuedRegistrationCertificate certificate = findOrCreateRegistrationCertificate(
                    portalToken,
                    organizationId,
                    environment,
                    RegistrationCertificateType.CREDENTIAL_REQUEST,
                    credentialRequest.request().id(),
                    null,
                    metadata);

            realmConfigurator.configureRegistrationCertificate(target.id(), certificate.jwt());
            return registrationResult(
                    certificate,
                    metadata,
                    environment,
                    credentialRequest.request().id(),
                    credentialRequest.reused(),
                    null);
        }

        List<String> credentialIssuanceIds =
                findOrCreateCredentialIssuances(portalToken, organizationId, environment, credentials);
        IssuedRegistrationCertificate certificate = findOrCreateRegistrationCertificate(
                portalToken,
                organizationId,
                environment,
                RegistrationCertificateType.CREDENTIAL_ISSUANCE,
                null,
                credentialIssuanceIds,
                metadata);

        realmConfigurator.configureIssuerInfo(certificate.jwt());
        return registrationResult(certificate, metadata, environment, null, null, credentialIssuanceIds);
    }

    private static RegistrationCertificateResult registrationResult(
            IssuedRegistrationCertificate certificate,
            RegistrationMetadata metadata,
            String environment,
            String credentialRequestId,
            Boolean reusedCredentialRequest,
            List<String> credentialIssuanceIds) {
        return new RegistrationCertificateResult(
                certificate.jwt(),
                registrationResultName(certificate, metadata),
                environment,
                RegistrationCredentials.registrationCertificateExpiration(certificate.jwt()),
                credentialRequestId,
                reusedCredentialRequest,
                credentialIssuanceIds,
                certificate.reused());
    }

    private static RegistrationMetadata registrationMetadata(
            RegistrationCertificateRequest request, RegistrationTarget target) {
        boolean presentation = target.kind() == RegistrationKind.PRESENTATION;
        List<LocalizedText> purpose = presentation ? request.purpose() : List.of();
        String privacyPolicy = presentation ? request.privacyPolicy() : null;

        String name = StringUtil.isBlank(request.name())
                ? (StringUtil.isBlank(target.label()) ? "Registration certificate" : target.label())
                : request.name().trim();

        return new RegistrationMetadata(
                name,
                request.supportUri(),
                request.infoUri(),
                privacyPolicy,
                request.identifier(),
                request.serviceDescription(),
                purpose);
    }

    private static String hubEnvironment(String environment) {
        String normalized = environment == null ? "" : environment.trim().toLowerCase(Locale.ROOT);
        if (!Environment.SANDBOX.value().equals(normalized)
                && !Environment.LIVE.value().equals(normalized)) {
            throw new IllegalArgumentException("The environment must be either 'sandbox' or 'live'.");
        }
        return normalized;
    }

    private ResolvedCredentialRequest findOrCreateCredentialRequest(
            String token,
            String organizationId,
            String environment,
            List<HubCredential> credentials,
            RegistrationMetadata metadata) {
        for (CredentialRequest existing : listCredentialRequests(token, organizationId, environment)) {
            if (RegistrationCredentials.credentialSetKey(existing.credentials())
                    .equals(RegistrationCredentials.credentialSetKey(credentials))) {
                logger.infof(
                        "Reusing the EUDI Hub credential request %s of organization %s", existing.id(), organizationId);
                return new ResolvedCredentialRequest(existing, true);
            }
        }

        CredentialRequest created = hub.post(
                token,
                uris.credentialRequests(organizationId),
                new CredentialRequestCreationRequest(
                        metadata.name(),
                        metadata.purpose(),
                        credentials,
                        metadata.privacyPolicy(),
                        List.of(environment)),
                CredentialRequest.class);

        if (created == null || StringUtil.isBlank(created.id())) {
            throw EudiHubErrors.exception(SC_BAD_GATEWAY, "The EUDI Hub returned a credential request without an ID.");
        }

        return new ResolvedCredentialRequest(created, false);
    }

    private List<String> findOrCreateCredentialIssuances(
            String token, String organizationId, String environment, List<HubCredential> credentials) {
        List<CredentialIssuance> existing = listCredentialIssuances(token, organizationId, environment);
        Map<String, CredentialIssuance> byFormatAndType = new LinkedHashMap<>();
        for (CredentialIssuance issuance : existing) {
            if (issuance != null && issuance.credential() != null) {
                byFormatAndType.putIfAbsent(RegistrationCredentials.key(issuance.credential(), false), issuance);
            }
        }

        List<String> ids = new ArrayList<>();
        for (HubCredential credential : credentials) {
            String key = RegistrationCredentials.key(credential, false);
            CredentialIssuance issuance = byFormatAndType.get(key);
            boolean reused = issuance != null;
            if (!reused) {
                issuance = hub.post(
                        token,
                        uris.credentialIssuances(organizationId),
                        new CredentialIssuanceCreationRequest(
                                credential.type(),
                                new HubCredential(credential.format(), credential.type(), null),
                                List.of(environment)),
                        CredentialIssuance.class);
            }
            if (issuance == null || StringUtil.isBlank(issuance.id())) {
                throw EudiHubErrors.exception(
                        SC_BAD_GATEWAY, "The EUDI Hub returned a credential issuance without an ID.");
            }
            if (reused) {
                logger.infof("Reusing the EUDI Hub credential issuance %s for %s", issuance.id(), credential.type());
            } else {
                byFormatAndType.put(key, issuance);
            }
            ids.add(issuance.id());
        }
        return List.copyOf(ids);
    }

    private IssuedRegistrationCertificate findOrCreateRegistrationCertificate(
            String token,
            String organizationId,
            String environment,
            RegistrationCertificateType type,
            String credentialRequestId,
            List<String> credentialIssuanceIds,
            RegistrationMetadata metadata) {
        List<RegistrationCertificate> candidates =
                new ArrayList<>(listRegistrationCertificates(token, organizationId, environment));
        candidates.sort(Comparator.comparing(
                RegistrationCertificate::expirationDate, Comparator.nullsLast(Comparator.reverseOrder())));

        for (RegistrationCertificate candidate : candidates) {
            if (!matchesRegistrationTarget(candidate, type, credentialRequestId, credentialIssuanceIds)) {
                continue;
            }
            String jwt = downloadRegistrationCertificate(token, organizationId, candidate.id());
            logger.infof(
                    "Reusing the EUDI Hub registration certificate %s of organization %s",
                    candidate.id(), organizationId);
            return new IssuedRegistrationCertificate(jwt, candidate, true);
        }

        RegistrationCertificate created = hub.post(
                token,
                uris.registrationCertificates(organizationId),
                new RegistrationCertificateCreationRequest(
                        metadata.name(),
                        environment,
                        metadata.identifier(),
                        metadata.serviceDescription(),
                        metadata.supportUri(),
                        metadata.infoUri(),
                        type,
                        credentialRequestId,
                        credentialIssuanceIds),
                RegistrationCertificate.class);
        if (created == null || StringUtil.isBlank(created.id())) {
            throw EudiHubErrors.exception(
                    SC_BAD_GATEWAY, "The EUDI Hub returned a registration certificate without an ID.");
        }

        String jwt;
        try {
            jwt = downloadRegistrationCertificate(token, organizationId, created.id());
        } catch (WebApplicationException e) {
            logger.warnf(
                    "Registration certificate %s could not be downloaded and was left in place for inspection.",
                    created.id());
            throw e;
        }
        return new IssuedRegistrationCertificate(jwt, created, false);
    }

    private static boolean matchesRegistrationTarget(
            RegistrationCertificate certificate,
            RegistrationCertificateType type,
            String credentialRequestId,
            List<String> credentialIssuanceIds) {
        if (certificate.status() != CertificateStatus.VALID || type != certificate.type()) {
            return false;
        }
        if (type == RegistrationCertificateType.CREDENTIAL_REQUEST) {
            return Objects.equals(credentialRequestId, certificate.credentialRequestId());
        }
        return new HashSet<>(
                        Optional.ofNullable(certificate.credentialIssuanceIds()).orElseGet(List::of))
                .equals(new HashSet<>(Optional.ofNullable(credentialIssuanceIds).orElseGet(List::of)));
    }

    private String downloadRegistrationCertificate(String token, String organizationId, String certificateId) {
        byte[] payload = hub.download(token, uris.registrationCertificateDownload(organizationId, certificateId));
        String jwt = new String(payload, StandardCharsets.UTF_8).trim();
        if (!RegistrationCredentials.isJwt(jwt)) {
            logger.errorf("The EUDI Hub download of registration certificate %s did not contain a JWT.", certificateId);
            throw EudiHubErrors.exception(SC_BAD_GATEWAY, "The EUDI Hub returned an invalid registration certificate.");
        }
        return jwt;
    }

    /** Lists access certificates for an organization in the requested environment. */
    private List<AccessCertificate> listAccessCertificates(String token, String organizationId, String environment) {
        AccessCertificatePage page =
                hub.get(token, uris.accessCertificates(organizationId, environment), AccessCertificatePage.class);
        return page.items() == null
                ? List.of()
                : page.items().stream().filter(Objects::nonNull).toList();
    }

    /**
     * Lists the credential requests of an organization in the requested environment. Returns an
     * empty list when the Hub page has no items; {@code null} entries are skipped.
     */
    private List<CredentialRequest> listCredentialRequests(String token, String organizationId, String environment) {
        CredentialRequestPage page =
                hub.get(token, uris.credentialRequests(organizationId, environment), CredentialRequestPage.class);
        return page.items() == null
                ? List.of()
                : page.items().stream().filter(Objects::nonNull).toList();
    }

    /**
     * Lists the credential issuances of an organization in the requested environment. Returns an
     * empty list when the Hub page has no items; {@code null} entries are skipped.
     */
    private List<CredentialIssuance> listCredentialIssuances(String token, String organizationId, String environment) {
        CredentialIssuancePage page =
                hub.get(token, uris.credentialIssuances(organizationId, environment), CredentialIssuancePage.class);
        return page.items() == null
                ? List.of()
                : page.items().stream().filter(Objects::nonNull).toList();
    }

    /**
     * Lists the registration certificates of an organization in the requested environment. Returns
     * an empty list when the Hub page has no items; {@code null} entries are skipped.
     */
    private List<RegistrationCertificate> listRegistrationCertificates(
            String token, String organizationId, String environment) {
        RegistrationCertificatePage page = hub.get(
                token, uris.registrationCertificates(organizationId, environment), RegistrationCertificatePage.class);
        return page.items() == null
                ? List.of()
                : page.items().stream().filter(Objects::nonNull).toList();
    }

    /** Retrieves the Hub details for an organization. */
    private OrganizationDetails getDetails(String token, String organizationId) {
        return hub.get(token, uris.organization(organizationId), OrganizationDetails.class);
    }

    /** Downloads the specified access certificate for key matching or reuse. */
    private byte[] downloadAccessCertificate(String token, String organizationId, AccessCertificate certificate) {
        return hub.download(token, uris.accessCertificateDownload(organizationId, certificate.id()));
    }

    /** Resolves the realm's configured OpenID4VP signing key. */
    private KeyWrapper getSigningKey() {
        try {
            // The discovery service only needs the session for this lookup; DCQL
            // capabilities are irrelevant here.
            return new VerifierDiscoveryService(session, null).getSigningKey(false);
        } catch (IllegalArgumentException | IllegalStateException e) {
            logger.error("Could not get the OpenID4VP signing key.", e);
            throw EudiHubErrors.exception(SC_CONFLICT, e.getMessage());
        }
    }

    /** Creates a certificate signing request for the signing key and requested name. */
    private static String createCertificateSigningRequest(KeyWrapper signingKey, String name) {
        if (signingKey == null || !(signingKey.getPrivateKey() instanceof PrivateKey privateKey)) {
            throw EudiHubErrors.exception(SC_INTERNAL_SERVER_ERROR, "The OpenID4VP signing key has no private key.");
        }
        if (!(signingKey.getPublicKey() instanceof PublicKey publicKey)) {
            throw EudiHubErrors.exception(SC_INTERNAL_SERVER_ERROR, "The OpenID4VP signing key has no public key.");
        }

        try {
            return ExtendedCertificateUtils.generateCsr(privateKey, publicKey, signingKey.getAlgorithm(), name);
        } catch (RuntimeException e) {
            logger.error("Could not create the certificate signing request.", e);
            throw EudiHubErrors.exception(
                    SC_INTERNAL_SERVER_ERROR, "Could not create the certificate signing request.");
        }
    }

    /**
     * Verifies that a certificate received from the EUDI Hub is a valid X.509 certificate bound to
     * the OpenID4VP signing key, then wraps it in the result returned to the admin UI.
     */
    private static AccessCertificateResult toAccessCertificateResult(byte[] der, String name, KeyWrapper signingKey) {
        if (!(signingKey.getPublicKey() instanceof PublicKey publicKey)) {
            throw EudiHubErrors.exception(SC_INTERNAL_SERVER_ERROR, "The OpenID4VP signing key has no public key.");
        }

        X509Certificate certificate;
        try {
            certificate = CertificateUtil.parseCertificate(der);
        } catch (CertificateException | IllegalArgumentException e) {
            logger.error("The EUDI Hub returned a malformed access certificate.", e);
            throw EudiHubErrors.exception(
                    SC_BAD_GATEWAY,
                    "The EUDI Hub returned an access certificate that is not a valid X.509 certificate.");
        }

        try {
            CertificateUtil.validateAccessCertificate(certificate, publicKey);
        } catch (VerificationException e) {
            logger.error("The EUDI Hub returned an invalid access certificate.", e);
            throw EudiHubErrors.exception(SC_BAD_GATEWAY, e.getMessage());
        }

        return new AccessCertificateResult(Base64.getEncoder().encodeToString(der), name);
    }

    private static String registrationResultName(
            IssuedRegistrationCertificate certificate, RegistrationMetadata metadata) {
        if (certificate.reused()
                && certificate.certificate() != null
                && StringUtil.isNotBlank(certificate.certificate().name())) {
            return certificate.certificate().name();
        }
        return metadata.name();
    }

    /** Sends requests to the Hub and interprets its responses. */
    static final class HubClient {

        /** Upper bound for a certificate payload; X.509 certificates are only a few kilobytes. */
        static final int MAX_CERTIFICATE_RESPONSE_BYTES = 64 * 1024;

        private final EudiHubClientProvider provider;

        private HubClient(EudiHubClientProvider provider) {
            this.provider = provider;
        }

        <T> T get(String token, URI uri, Class<T> responseType) {
            try {
                return readJson(provider.get(token, uri), responseType);
            } catch (IOException e) {
                throw jsonFailure(e);
            }
        }

        <T> T post(String token, URI uri, Object body, Class<T> responseType) {
            try {
                return readJson(provider.post(token, uri, body), responseType);
            } catch (IOException e) {
                throw jsonFailure(e);
            }
        }

        byte[] download(String token, URI uri) {
            DownloadResponse response;
            try {
                response = provider.download(token, uri, MAX_CERTIFICATE_RESPONSE_BYTES);
            } catch (IOException e) {
                logger.error("The EUDI Hub could not be reached or answered with an invalid certificate.", e);
                throw EudiHubErrors.exception(
                        SC_BAD_GATEWAY, "The EUDI Hub could not be reached or answered with an invalid certificate.");
            }
            return certificatePayload(response);
        }

        /** Validates a download response and returns the certificate payload. */
        static byte[] certificatePayload(DownloadResponse response) {
            byte[] payload = response.payload();
            if (payload == null) {
                logger.debugf(
                        "The EUDI Hub responded with HTTP status %s without a certificate payload.", response.status());
                if (isErrorStatus(response.status())) {
                    throw EudiHubErrors.exception(response.status(), "The EUDI Hub rejected the request.");
                }
                throw EudiHubErrors.exception(SC_BAD_GATEWAY, "The EUDI Hub returned an empty certificate response.");
            }
            if (isErrorStatus(response.status())) {
                logger.debugf(
                        "The EUDI Hub responded with HTTP status %s while downloading a certificate.",
                        response.status());
                throw EudiHubErrors.exception(
                        response.status(), problemDetail(new String(payload, StandardCharsets.UTF_8)));
            }
            if (payload.length > MAX_CERTIFICATE_RESPONSE_BYTES) {
                logger.warnf(
                        "The EUDI Hub certificate response exceeded the maximum of %s bytes.",
                        MAX_CERTIFICATE_RESPONSE_BYTES);
                throw EudiHubErrors.exception(
                        SC_BAD_GATEWAY, "The EUDI Hub returned a certificate response that is too large.");
            }
            return payload;
        }

        private static <T> T readJson(JsonResponse response, Class<T> responseType) throws IOException {
            if (isErrorStatus(response.status())) {
                logger.debugf("The EUDI Hub responded with HTTP status %s.", response.status());
                throw EudiHubErrors.exception(response.status(), problemDetail(response.body()));
            }
            String body = response.body();
            if (StringUtil.isBlank(body)) {
                logger.debugf("The EUDI Hub responded with HTTP status %s without a response body.", response.status());
                throw EudiHubErrors.exception(SC_BAD_GATEWAY, "The EUDI Hub returned an empty response.");
            }
            return JsonSerialization.mapper.readValue(body, responseType);
        }

        private static WebApplicationException jsonFailure(IOException cause) {
            logger.error("The EUDI Hub could not be reached or answered with invalid JSON.", cause);
            return EudiHubErrors.exception(
                    SC_BAD_GATEWAY, "The EUDI Hub could not be reached or answered with invalid JSON.");
        }

        private static boolean isErrorStatus(int status) {
            return status < SC_OK || status >= SC_MULTIPLE_CHOICES;
        }

        /** Extracts the title and detail from a Hub problem response, or returns a generic message. */
        private static String problemDetail(String payload) {
            try {
                ProblemDetail problem = JsonSerialization.mapper.readValue(payload, ProblemDetail.class);
                if (problem != null) {
                    String detail = Stream.of(problem.title(), problem.detail())
                            .filter(value -> !StringUtil.isBlank(value))
                            .collect(Collectors.joining(": "));
                    if (!detail.isEmpty()) {
                        return detail;
                    }
                }
            } catch (IOException e) {
                logger.warnf(e, "The EUDI Hub returned an error response that was not valid problem JSON.");
            }

            return "The EUDI Hub rejected the request.";
        }
    }
}
