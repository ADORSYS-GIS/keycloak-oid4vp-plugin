package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.apache.http.HttpStatus.SC_BAD_GATEWAY;
import static org.apache.http.HttpStatus.SC_CONFLICT;
import static org.apache.http.HttpStatus.SC_INTERNAL_SERVER_ERROR;
import static org.apache.http.HttpStatus.SC_MULTIPLE_CHOICES;
import static org.apache.http.HttpStatus.SC_OK;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.adorsysgis.keycloak.protocol.oid4vc.crypto.ExtendedCertificateUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.EudiHubClientProvider.DownloadResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.EudiHubClientProvider.JsonResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.AccessCertificateResult;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Environment;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.ExistingCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.HubCredential;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Identifier;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.LocalizedText;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Organization;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationCertificateRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationCertificateResult;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationTarget;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationTargetsResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.ServiceDescription;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificateCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificatePage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.AccessCertificateStatus;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialIssuance;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialIssuanceCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialIssuancePage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialRequestCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialRequestPage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationDetails;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationPage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationSummary;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.ProblemDetail;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificate;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificateCreationRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificatePage;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.OID4VPUserAuthEndpointBase;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.authenticator.OID4VPAuthenticatorFactory;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.profile.AuthenticationProfile;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.profile.CredentialRequirement;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.profile.OID4VPProfileConfig;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.VerifierDiscoveryService;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.trust.CertificateUtil;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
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
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jboss.logging.Logger;
import org.keycloak.OAuthErrorException;
import org.keycloak.common.VerificationException;
import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.constants.OID4VCIConstants;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.oid4vci.CredentialScopeModel;
import org.keycloak.protocol.oid4vc.issuance.OID4VCIssuerWellKnownProvider;
import org.keycloak.protocol.oid4vc.model.CredentialBuildConfig;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;
import org.keycloak.util.JsonSerialization;
import org.keycloak.utils.StringUtil;

/**
 * Client for the Organization API of the German EUDI Hub.
 *
 * <p>Every call takes the portal access token of the user and uses it for that request only. The
 * token is never stored or logged.
 */
public class EudiHubService {

    private static final Logger logger = Logger.getLogger(EudiHubService.class);

    /** Organization API of the production EUDI Hub. */
    static final String DEFAULT_BASE_URL = "https://api.eudi-hub.gov.de/org-management";

    private final KeycloakSession session;
    private final RealmModel realm;
    private final String baseUrl;
    private final HubClient hub;
    private final ExistingAccessCertificateFinder existingAccessCertificateFinder;

    public EudiHubService(KeycloakSession session) {
        this(session, DEFAULT_BASE_URL);
    }

    EudiHubService(KeycloakSession session, String baseUrl) {
        this.session = session;
        this.realm = session.getContext().getRealm();
        this.baseUrl = baseUrl;
        this.hub = new HubClient(session.getProvider(EudiHubClientProvider.class));
        this.existingAccessCertificateFinder =
                new ExistingAccessCertificateFinder(this::listAccessCertificates, this::downloadAccessCertificate);
    }

    /**
     * Returns the organizations the token's user is assigned to, together with the environment and
     * support URIs the certificate request needs.
     */
    public List<Organization> listOrganizations(String token) {
        String portalToken = Objects.requireNonNull(token, "The portal access token is required.");
        OrganizationPage page = hub.get(portalToken, urlBuilder().path("/v1/me").build(), OrganizationPage.class);

        List<Organization> result = new ArrayList<>();
        for (OrganizationSummary entry : page.organizations()) {
            String organizationId = entry.id();
            OrganizationDetails details = getDetails(portalToken, organizationId);
            result.add(new Organization(
                    organizationId,
                    entry.name(),
                    environmentOptions(details),
                    supportUris(details),
                    identifiers(details),
                    serviceDescriptions(details),
                    privacyPolicyUris(details),
                    infoUris(details)));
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
                    accessCertificatesUri(organizationId).build(),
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
            AccessCertificateStatus status = existing.certificate().status();
            if (status != AccessCertificateStatus.VALID) {
                throw error(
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

        byte[] certificate = hub.download(portalToken, accessCertificateDownloadUri(organizationId, created.id()));
        return toAccessCertificateResult(certificate, created.name(), signingKey);
    }

    /** Detects the presentation and issuance targets registration certificates can be configured for. */
    public RegistrationTargetsResponse registrationCertificateTargets() {
        List<RegistrationTarget> presentation;
        try {
            presentation = presentationTargets();
        } catch (RuntimeException e) {
            // Issuance certificates do not depend on the OpenID4VP flow; keep the issuance target usable.
            logger.debugf(e, "Could not detect presentation registration targets: %s", e.getMessage());
            presentation = List.of();
        }
        return new RegistrationTargetsResponse(presentation, List.of(issuerTarget()));
    }

    /**
     * Registers or reuses the EUDI Hub credential request or credential issuances for the selected
     * target, obtains a matching registration certificate and configures it in the realm.
     */
    public RegistrationCertificateResult requestRegistrationCertificate(RegistrationCertificateRequest request) {
        String portalToken = Objects.requireNonNull(request.token(), "The portal access token is required.");
        if (StringUtil.isBlank(request.organizationId())) {
            throw new IllegalArgumentException("The organization ID is required.");
        }

        String organizationId = request.organizationId().trim();
        String environment = hubEnvironment(request.environment());
        String kind = registrationKind(request.type());
        RegistrationTarget target = resolveRegistrationTarget(kind, request.targetId());
        List<HubCredential> credentials = registrationCredentials(request.credentials(), target, kind);
        OrganizationDetails details = getDetails(portalToken, organizationId);
        RegistrationMetadata metadata = registrationMetadata(request, details, kind, target);

        if ("presentation".equals(kind)) {
            ResolvedCredentialRequest credentialRequest = findOrCreateCredentialRequest(
                    portalToken,
                    organizationId,
                    environment,
                    metadata.name(),
                    metadata.purpose(),
                    credentials,
                    metadata.privacyPolicy());
            IssuedRegistrationCertificate certificate = findOrCreateRegistrationCertificate(
                    portalToken,
                    organizationId,
                    environment,
                    "credentialRequest",
                    credentialRequest.request().id(),
                    null,
                    metadata,
                    credentials);

            configurePresentationRegistrationCertificate(target.id(), certificate.jwt());
            return new RegistrationCertificateResult(
                    certificate.jwt(),
                    registrationResultName(certificate, metadata),
                    environment,
                    registrationCertificateExpiration(certificate.jwt()),
                    credentialRequest.request().id(),
                    credentialRequest.reused(),
                    null,
                    certificate.reused());
        }

        List<String> credentialIssuanceIds =
                findOrCreateCredentialIssuances(portalToken, organizationId, environment, credentials);
        IssuedRegistrationCertificate certificate = findOrCreateRegistrationCertificate(
                portalToken,
                organizationId,
                environment,
                "credentialIssuance",
                null,
                credentialIssuanceIds,
                metadata,
                credentials);

        configureIssuerInfo(certificate.jwt());
        return new RegistrationCertificateResult(
                certificate.jwt(),
                registrationResultName(certificate, metadata),
                environment,
                registrationCertificateExpiration(certificate.jwt()),
                null,
                null,
                credentialIssuanceIds,
                certificate.reused());
    }

    private List<RegistrationTarget> presentationTargets() {
        AuthenticationExecutionModel execution = findAuthenticatorExecution();
        AuthenticatorConfigModel config = authenticatorConfig(execution);
        Map<String, String> rawConfig = OID4VPAuthenticatorFactory.normalizeTextConfigValues(config);
        List<AuthenticationProfile> profiles = new OID4VPProfileConfig(config).getProfiles();

        List<HubCredential> globalCredentials = mergeCredentials(profiles.stream()
                .flatMap(profile -> hubCredentials(profile).stream())
                .toList());
        String globalCertificate = rawConfig.get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG);

        List<RegistrationTarget> targets = new ArrayList<>();
        targets.add(new RegistrationTarget(
                "global",
                "presentation",
                "Global default (all profiles)",
                globalCredentials,
                StringUtil.isBlank(globalCertificate) ? null : globalCertificate,
                registrationCertificateExpiration(globalCertificate)));

        // A profile-level certificate only takes effect when explicit profiles are configured.
        if (StringUtil.isNotBlank(rawConfig.get(OID4VPAuthenticatorFactory.PROFILES_CONFIG))) {
            for (AuthenticationProfile profile : profiles) {
                String certificate = profile.getRegistrationCertificate();
                targets.add(new RegistrationTarget(
                        profile.getId(),
                        "presentation",
                        StringUtil.isBlank(profile.getDescription()) ? profile.getId() : profile.getDescription(),
                        mergeCredentials(hubCredentials(profile)),
                        StringUtil.isBlank(certificate) ? null : certificate,
                        registrationCertificateExpiration(certificate)));
            }
        }
        return List.copyOf(targets);
    }

    private RegistrationTarget issuerTarget() {
        List<HubCredential> credentials = realm.getClientScopesStream()
                .filter(scope -> OID4VCIConstants.OID4VC_PROTOCOL.equals(scope.getProtocol()))
                .map(CredentialScopeModel::new)
                .sorted(Comparator.comparing(
                        CredentialScopeModel::getScope, Comparator.nullsLast(String::compareToIgnoreCase)))
                .map(scope ->
                        new HubCredential(scope.getFormat(), CredentialBuildConfig.resolveCredentialType(scope), null))
                .filter(credential ->
                        StringUtil.isNotBlank(credential.format()) && StringUtil.isNotBlank(credential.type()))
                .toList();
        String certificate = issuerInfoCertificate();
        return new RegistrationTarget(
                "issuer",
                "issuance",
                "Issuer metadata",
                mergeCredentials(credentials),
                certificate,
                registrationCertificateExpiration(certificate));
    }

    private static List<HubCredential> hubCredentials(AuthenticationProfile profile) {
        List<HubCredential> credentials = new ArrayList<>();
        for (CredentialRequirement requirement : profile.getCredentials()) {
            List<HubCredential.Claim> claims = requirement.getClaimReferences().stream()
                    .map(reference -> new HubCredential.Claim(
                            reference.isNamespaced()
                                    ? List.of(reference.namespace(), reference.name())
                                    : List.of(reference.name())))
                    .toList();
            for (String type : requirement.getCredentialTypes()) {
                if (StringUtil.isNotBlank(type)) {
                    credentials.add(new HubCredential(requirement.getFormat(), type, claims));
                }
            }
        }
        return List.copyOf(credentials);
    }

    private RegistrationTarget resolveRegistrationTarget(String kind, String targetId) {
        if ("issuance".equals(kind)) {
            return issuerTarget();
        }

        List<RegistrationTarget> targets = presentationTargets();
        String requestedId = StringUtil.isBlank(targetId) ? targets.getFirst().id() : targetId.trim();
        return targets.stream()
                .filter(target -> target.id().equals(requestedId))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException(
                        "The selected OpenID4VP authentication profile no longer exists."));
    }

    private static List<HubCredential> registrationCredentials(
            List<HubCredential> requested, RegistrationTarget target, String kind) {
        List<HubCredential> source = requested == null || requested.isEmpty() ? target.credentials() : requested;
        if (source.isEmpty()) {
            throw new IllegalArgumentException(
                    "No credential types were detected for the selected target. Configure them before requesting a certificate.");
        }

        boolean issuance = "issuance".equals(kind);
        List<HubCredential> credentials = new ArrayList<>();
        for (HubCredential credential : source) {
            if (credential == null || StringUtil.isBlank(credential.type())) {
                throw new IllegalArgumentException("Every registration credential needs a credential type.");
            }
            String format = registrationFormat(credential.format());
            List<HubCredential.Claim> claims = issuance ? null : normalizeClaims(credential.claims());
            if (!issuance && claims.isEmpty()) {
                throw new IllegalArgumentException(
                        "Every credential request needs at least one attribute (claim path).");
            }
            credentials.add(new HubCredential(format, credential.type().trim(), claims));
        }
        return mergeCredentials(credentials);
    }

    private static String registrationFormat(String format) {
        String normalized = format == null ? "" : format.trim().toLowerCase(Locale.ROOT);
        if (!"dc+sd-jwt".equals(normalized) && !"mso_mdoc".equals(normalized)) {
            throw new IllegalArgumentException(
                    "The EUDI Hub supports the credential formats 'dc+sd-jwt' and 'mso_mdoc' only.");
        }
        return normalized;
    }

    private static List<HubCredential.Claim> normalizeClaims(List<HubCredential.Claim> claims) {
        if (claims == null) {
            return List.of();
        }

        Map<String, HubCredential.Claim> normalized = new LinkedHashMap<>();
        for (HubCredential.Claim claim : claims) {
            if (claim == null || claim.path() == null) {
                continue;
            }
            List<String> path = claim.path().stream()
                    .filter(Objects::nonNull)
                    .map(String::trim)
                    .filter(segment -> !segment.isEmpty())
                    .toList();
            if (!path.isEmpty()) {
                normalized.putIfAbsent(String.join("/", path), new HubCredential.Claim(path));
            }
        }
        return List.copyOf(normalized.values());
    }

    /**
     * Merges credentials with the same format and type, combining their claim paths into one
     * superset. Ordering follows the first occurrence.
     */
    private static List<HubCredential> mergeCredentials(List<HubCredential> credentials) {
        Map<String, HubCredential> merged = new LinkedHashMap<>();
        for (HubCredential credential : credentials) {
            String key = credential.format() + "|" + credential.type();
            HubCredential existing = merged.get(key);
            if (existing == null) {
                merged.put(key, credential);
                continue;
            }
            if (existing.claims() == null && credential.claims() == null) {
                continue;
            }

            Map<String, HubCredential.Claim> claims = new LinkedHashMap<>();
            Stream.concat(
                            existing.claims() == null ? Stream.empty() : existing.claims().stream(),
                            credential.claims() == null ? Stream.empty() : credential.claims().stream())
                    .filter(claim -> claim != null && claim.path() != null)
                    .forEach(claim -> claims.putIfAbsent(String.join("/", claim.path()), claim));
            merged.put(key, new HubCredential(existing.format(), existing.type(), List.copyOf(claims.values())));
        }
        return List.copyOf(merged.values());
    }

    private static RegistrationMetadata registrationMetadata(
            RegistrationCertificateRequest request,
            OrganizationDetails details,
            String kind,
            RegistrationTarget target) {
        Identifier identifier = request.identifier() != null ? request.identifier() : firstIdentifier(details);
        if (identifier == null || StringUtil.isBlank(identifier.type()) || StringUtil.isBlank(identifier.value())) {
            throw new IllegalArgumentException(
                    "An official organization identifier is required for a registration certificate.");
        }

        List<LocalizedText> serviceDescription = registrationTexts(request.serviceDescription());
        if (serviceDescription.isEmpty()) {
            serviceDescription = defaultServiceDescription(details);
        }
        requireGermanAndEnglish("service description", serviceDescription);

        boolean presentation = "presentation".equals(kind);
        List<LocalizedText> purpose = List.of();
        if (presentation) {
            purpose = registrationTexts(request.purpose());
            if (purpose.isEmpty()) {
                purpose = serviceDescription;
            }
            requireGermanAndEnglish("purpose", purpose);
        }

        String supportUri = firstText(
                request.supportUri(),
                first(
                        details == null || details.contactInformation() == null
                                ? null
                                : details.contactInformation().supportUris()));
        String infoUri = firstText(
                request.infoUri(),
                first(
                        details == null || details.contactInformation() == null
                                ? null
                                : details.contactInformation().infoUris()));
        String privacyPolicy = presentation
                ? firstText(
                        request.privacyPolicy(),
                        first(
                                details == null || details.legalInformation() == null
                                        ? null
                                        : details.legalInformation().privacyPolicyUris()))
                : null;

        if (StringUtil.isBlank(supportUri)) {
            throw new IllegalArgumentException("A support URI is required for a registration certificate.");
        }
        if (StringUtil.isBlank(infoUri)) {
            throw new IllegalArgumentException("An info URI is required for a registration certificate.");
        }
        if (presentation && StringUtil.isBlank(privacyPolicy)) {
            throw new IllegalArgumentException(
                    "A privacy policy URI is required for a presentation registration certificate.");
        }

        String name = StringUtil.isBlank(request.name())
                ? (StringUtil.isBlank(target.label()) ? "Registration certificate" : target.label())
                : request.name().trim();
        return new RegistrationMetadata(
                name,
                supportUri,
                infoUri,
                privacyPolicy,
                new Identifier(identifier.type().trim(), identifier.value().trim()),
                serviceDescription,
                purpose);
    }

    private static List<LocalizedText> registrationTexts(List<LocalizedText> texts) {
        if (texts == null) {
            return List.of();
        }
        Map<String, LocalizedText> normalized = new LinkedHashMap<>();
        for (LocalizedText text : texts) {
            if (text == null || StringUtil.isBlank(text.lang()) || StringUtil.isBlank(text.content())) {
                continue;
            }
            String lang = text.lang().trim().toLowerCase(Locale.ROOT);
            if (lang.matches("[a-z]{2}")) {
                normalized.putIfAbsent(
                        lang, new LocalizedText(lang, text.content().trim()));
            }
        }
        return List.copyOf(normalized.values());
    }

    private static void requireGermanAndEnglish(String field, List<LocalizedText> texts) {
        Set<String> languages = texts.stream().map(LocalizedText::lang).collect(Collectors.toSet());
        if (!languages.contains("de") || !languages.contains("en")) {
            throw new IllegalArgumentException(
                    "The %s must contain German (de) and English (en) texts.".formatted(field));
        }
    }

    private static List<LocalizedText> defaultServiceDescription(OrganizationDetails details) {
        if (details == null || details.serviceDescription() == null) {
            return List.of();
        }
        return details.serviceDescription().stream()
                .filter(Objects::nonNull)
                .map(ServiceDescription::descriptions)
                .filter(Objects::nonNull)
                .map(EudiHubService::registrationTexts)
                .filter(texts -> !texts.isEmpty())
                .findFirst()
                .orElse(List.of());
    }

    private static Identifier firstIdentifier(OrganizationDetails details) {
        List<Identifier> identifiers = identifiers(details);
        return identifiers.isEmpty() ? null : identifiers.getFirst();
    }

    private static List<Identifier> identifiers(OrganizationDetails details) {
        if (details == null
                || details.legalInformation() == null
                || details.legalInformation().identifier() == null) {
            return List.of();
        }
        return details.legalInformation().identifier().stream()
                .filter(identifier -> identifier != null
                        && StringUtil.isNotBlank(identifier.type())
                        && StringUtil.isNotBlank(identifier.value()))
                .map(identifier -> new Identifier(
                        identifier.type().trim(), identifier.value().trim()))
                .toList();
    }

    private static List<ServiceDescription> serviceDescriptions(OrganizationDetails details) {
        if (details == null || details.serviceDescription() == null) {
            return List.of();
        }
        return details.serviceDescription().stream()
                .filter(Objects::nonNull)
                .map(description ->
                        new ServiceDescription(description.name(), registrationTexts(description.descriptions())))
                .filter(description -> !description.descriptions().isEmpty())
                .toList();
    }

    private static List<String> privacyPolicyUris(OrganizationDetails details) {
        return details == null
                        || details.legalInformation() == null
                        || details.legalInformation().privacyPolicyUris() == null
                ? List.of()
                : distinctTexts(details.legalInformation().privacyPolicyUris());
    }

    private static List<String> infoUris(OrganizationDetails details) {
        return details == null
                        || details.contactInformation() == null
                        || details.contactInformation().infoUris() == null
                ? List.of()
                : distinctTexts(details.contactInformation().infoUris());
    }

    private static List<String> distinctTexts(List<String> values) {
        return values.stream()
                .filter(StringUtil::isNotBlank)
                .map(String::trim)
                .distinct()
                .toList();
    }

    private static String first(List<String> values) {
        return values == null
                ? null
                : values.stream()
                        .filter(StringUtil::isNotBlank)
                        .map(String::trim)
                        .findFirst()
                        .orElse(null);
    }

    private static String firstText(String preferred, String fallback) {
        return StringUtil.isNotBlank(preferred) ? preferred.trim() : fallback;
    }

    private static String registrationKind(String type) {
        String normalized = type == null ? "" : type.trim().toLowerCase(Locale.ROOT);
        if (!"presentation".equals(normalized) && !"issuance".equals(normalized)) {
            throw new IllegalArgumentException(
                    "The registration certificate type must be either 'presentation' or 'issuance'.");
        }
        return normalized;
    }

    private static String hubEnvironment(String environment) {
        String normalized = environment == null ? "" : environment.trim().toLowerCase(Locale.ROOT);
        if (!Environment.SANDBOX.value().equals(normalized)
                && !Environment.LIVE.value().equals(normalized)) {
            throw new IllegalArgumentException("The environment must be either 'sandbox' or 'live'.");
        }
        return normalized;
    }

    private static String credentialKey(HubCredential credential, boolean includeClaims) {
        return credential.format()
                + "|"
                + credential.type()
                + (includeClaims ? "|" + claimPathKey(credential.claims()) : "");
    }

    private static String claimPathKey(List<HubCredential.Claim> claims) {
        if (claims == null) {
            return "";
        }
        return claims.stream()
                .filter(claim -> claim != null && claim.path() != null)
                .map(claim -> String.join("/", claim.path()))
                .sorted()
                .collect(Collectors.joining(","));
    }

    private ResolvedCredentialRequest findOrCreateCredentialRequest(
            String token,
            String organizationId,
            String environment,
            String name,
            List<LocalizedText> purpose,
            List<HubCredential> credentials,
            String privacyPolicy) {
        for (CredentialRequest existing : listCredentialRequests(token, organizationId, environment)) {
            if (sameCredentialRequest(existing, purpose, credentials, privacyPolicy)) {
                logger.infof(
                        "Reusing the EUDI Hub credential request %s of organization %s", existing.id(), organizationId);
                return new ResolvedCredentialRequest(existing, true);
            }
        }

        CredentialRequest created = hub.post(
                token,
                credentialRequestsUri(organizationId),
                new CredentialRequestCreationRequest(name, purpose, credentials, privacyPolicy, List.of(environment)),
                CredentialRequest.class);
        requireId(created == null ? null : created.id(), "credential request");
        return new ResolvedCredentialRequest(created, false);
    }

    private static boolean sameCredentialRequest(
            CredentialRequest existing,
            List<LocalizedText> purpose,
            List<HubCredential> credentials,
            String privacyPolicy) {
        return Objects.equals(existing.privacyPolicy(), privacyPolicy)
                && textSetKey(existing.purpose()).equals(textSetKey(purpose))
                && credentialSetKey(existing.credentials(), true).equals(credentialSetKey(credentials, true));
    }

    private static String textSetKey(List<LocalizedText> texts) {
        if (texts == null) {
            return "";
        }
        return texts.stream()
                .filter(Objects::nonNull)
                .map(text -> text.lang() + ":" + text.content())
                .sorted()
                .collect(Collectors.joining("|"));
    }

    private static String credentialSetKey(List<HubCredential> credentials, boolean includeClaims) {
        if (credentials == null) {
            return "";
        }
        return credentials.stream()
                .filter(Objects::nonNull)
                .map(credential -> credentialKey(credential, includeClaims))
                .sorted()
                .collect(Collectors.joining("|"));
    }

    private List<String> findOrCreateCredentialIssuances(
            String token, String organizationId, String environment, List<HubCredential> credentials) {
        List<CredentialIssuance> existing = listCredentialIssuances(token, organizationId, environment);
        Map<String, CredentialIssuance> byType = new LinkedHashMap<>();
        for (CredentialIssuance issuance : existing) {
            if (issuance != null && issuance.credential() != null) {
                byType.putIfAbsent(
                        credentialKey(
                                new HubCredential(
                                        issuance.credential().format(),
                                        issuance.credential().type(),
                                        null),
                                false),
                        issuance);
            }
        }

        List<String> ids = new ArrayList<>();
        for (HubCredential credential : credentials) {
            String key = credentialKey(credential, false);
            CredentialIssuance issuance = byType.get(key);
            if (issuance == null) {
                issuance = hub.post(
                        token,
                        credentialIssuancesUri(organizationId),
                        new CredentialIssuanceCreationRequest(
                                credential.type(),
                                new HubCredential(credential.format(), credential.type(), null),
                                List.of(environment)),
                        CredentialIssuance.class);
                requireId(issuance == null ? null : issuance.id(), "credential issuance");
                byType.put(key, issuance);
            } else {
                logger.infof("Reusing the EUDI Hub credential issuance %s for %s", issuance.id(), credential.type());
            }
            ids.add(issuance.id());
        }
        return List.copyOf(ids);
    }

    private IssuedRegistrationCertificate findOrCreateRegistrationCertificate(
            String token,
            String organizationId,
            String environment,
            String type,
            String credentialRequestId,
            List<String> credentialIssuanceIds,
            RegistrationMetadata metadata,
            List<HubCredential> credentials) {
        List<RegistrationCertificate> candidates =
                new ArrayList<>(listRegistrationCertificates(token, organizationId, environment));
        candidates.sort(Comparator.comparing(
                (RegistrationCertificate certificate) -> parseInstant(certificate.expirationDate()),
                Comparator.nullsLast(Comparator.reverseOrder())));

        boolean issuance = "credentialIssuance".equals(type);
        for (RegistrationCertificate candidate : candidates) {
            if (!matchesRegistrationTarget(candidate, type, credentialRequestId, credentialIssuanceIds)
                    || isPast(candidate.expirationDate())) {
                continue;
            }
            try {
                String jwt = downloadRegistrationCertificate(token, organizationId, candidate.id());
                validateRegistrationCertificate(jwt, credentials, issuance);
                logger.infof(
                        "Reusing the EUDI Hub registration certificate %s of organization %s",
                        candidate.id(), organizationId);
                return new IssuedRegistrationCertificate(jwt, candidate, true);
            } catch (WebApplicationException e) {
                logger.warnf(
                        e,
                        "Could not reuse EUDI Hub registration certificate %s; checking the next one",
                        candidate.id());
            }
        }

        RegistrationCertificate created = hub.post(
                token,
                registrationCertificatesUri(organizationId),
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
        requireId(created == null ? null : created.id(), "registration certificate");

        String jwt;
        try {
            jwt = downloadRegistrationCertificate(token, organizationId, created.id());
            validateRegistrationCertificate(jwt, credentials, issuance);
        } catch (WebApplicationException e) {
            logger.warnf(
                    "Registration certificate %s failed validation and was left in place for inspection.",
                    created.id());
            throw e;
        }
        return new IssuedRegistrationCertificate(jwt, created, false);
    }

    private static boolean matchesRegistrationTarget(
            RegistrationCertificate certificate,
            String type,
            String credentialRequestId,
            List<String> credentialIssuanceIds) {
        if (certificate.status() != AccessCertificateStatus.VALID || !type.equals(certificate.type())) {
            return false;
        }
        if ("credentialRequest".equals(type)) {
            return Objects.equals(credentialRequestId, certificate.credentialRequestId());
        }
        return new HashSet<>(
                        Optional.ofNullable(certificate.credentialIssuanceIds()).orElseGet(List::of))
                .equals(new HashSet<>(Optional.ofNullable(credentialIssuanceIds).orElseGet(List::of)));
    }

    private String downloadRegistrationCertificate(String token, String organizationId, String certificateId) {
        byte[] payload = hub.download(token, registrationCertificateDownloadUri(organizationId, certificateId));
        String jwt = new String(payload, StandardCharsets.UTF_8).trim();
        if (!isJwt(jwt)) {
            logger.errorf("The EUDI Hub download of registration certificate %s did not contain a JWT.", certificateId);
            throw error(SC_BAD_GATEWAY, "The EUDI Hub returned an invalid registration certificate.");
        }
        return jwt;
    }

    private static void validateRegistrationCertificate(String jwt, List<HubCredential> credentials, boolean issuance) {
        JsonNode payload = registrationCertificatePayload(jwt);
        long now = Instant.now().getEpochSecond();
        long skew = 60;
        JsonNode expires = payload.get("exp");
        if (expires != null && expires.canConvertToLong() && expires.asLong() + skew < now) {
            logger.error("The EUDI Hub returned an expired registration certificate.");
            throw error(SC_BAD_GATEWAY, "The EUDI Hub returned an expired registration certificate.");
        }
        JsonNode notBefore = payload.get("nbf");
        if (notBefore != null && notBefore.canConvertToLong() && notBefore.asLong() - skew > now) {
            logger.error("The EUDI Hub returned a registration certificate that is not yet valid.");
            throw error(SC_BAD_GATEWAY, "The EUDI Hub returned a registration certificate that is not yet valid.");
        }

        Set<String> authorized = registrationCertificateCredentialKeys(payload, !issuance);
        boolean authorizedAll = credentials.stream()
                .map(credential -> credentialKey(credential, !issuance))
                .allMatch(authorized::contains);
        if (!authorizedAll) {
            logger.error("The EUDI Hub registration certificate does not authorize the requested credentials.");
            throw error(
                    SC_BAD_GATEWAY,
                    "The EUDI Hub returned a registration certificate that does not authorize the requested credentials.");
        }
    }

    private static JsonNode registrationCertificatePayload(String jwt) {
        String[] parts = jwt.split("\\.");
        if (parts.length != 3) {
            throw error(SC_BAD_GATEWAY, "The EUDI Hub returned an invalid registration certificate.");
        }
        try {
            JsonNode payload =
                    JsonSerialization.mapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
            if (payload == null || !payload.isObject()) {
                throw error(SC_BAD_GATEWAY, "The EUDI Hub returned an invalid registration certificate.");
            }
            return payload;
        } catch (IOException | IllegalArgumentException e) {
            logger.error("The EUDI Hub returned an invalid registration certificate.", e);
            throw error(SC_BAD_GATEWAY, "The EUDI Hub returned an invalid registration certificate.");
        }
    }

    private static Set<String> registrationCertificateCredentialKeys(JsonNode payload, boolean includeClaims) {
        Set<String> keys = new HashSet<>();
        // Verifier certificates list authorized credentials under `credentials`; issuer
        // certificates list the provided attestations under `provides_attestations`.
        JsonNode credentials = payload.get(includeClaims ? "credentials" : "provides_attestations");
        if ((credentials == null || !credentials.isArray()) && !includeClaims) {
            credentials = payload.get("credentials");
        }
        if (credentials == null || !credentials.isArray()) {
            return keys;
        }

        for (JsonNode credential : credentials) {
            if (!credential.isObject()) {
                continue;
            }
            String format = text(credential.get("format"));
            JsonNode meta = credential.get("meta");
            String type = meta == null ? null : text(meta.get("doctype_value"));
            if (StringUtil.isBlank(type) && meta != null && meta.has("vct_values")) {
                JsonNode vctValues = meta.get("vct_values");
                if (vctValues.isArray() && !vctValues.isEmpty()) {
                    type = text(vctValues.get(0));
                }
            }
            if (StringUtil.isBlank(format) || StringUtil.isBlank(type)) {
                continue;
            }

            String key = format + "|" + type;
            if (includeClaims) {
                key += "|" + registrationCertificateClaimKey(credential);
            }
            keys.add(key);
        }
        return keys;
    }

    private static String registrationCertificateClaimKey(JsonNode credential) {
        JsonNode claims = credential.has("claims") ? credential.get("claims") : credential.get("claim");
        if (claims == null || !claims.isArray()) {
            return "";
        }

        List<String> paths = new ArrayList<>();
        for (JsonNode claim : claims) {
            JsonNode path = claim.get("path");
            if (path != null && path.isArray()) {
                List<String> segments = new ArrayList<>();
                path.forEach(segment -> segments.add(segment.asText()));
                if (!segments.isEmpty()) {
                    paths.add(String.join("/", segments));
                }
            }
        }
        paths.sort(String::compareTo);
        return String.join(",", paths);
    }

    private static String text(JsonNode node) {
        return node == null || !node.isTextual() ? null : node.asText();
    }

    private static boolean isJwt(String value) {
        String[] parts = value == null ? new String[0] : value.split("\\.");
        return parts.length == 3 && Stream.of(parts).noneMatch(StringUtil::isBlank);
    }

    private static String registrationCertificateExpiration(String jwt) {
        if (StringUtil.isBlank(jwt)) {
            return null;
        }
        try {
            String[] parts = jwt.split("\\.");
            if (parts.length != 3) {
                return null;
            }
            JsonNode payload =
                    JsonSerialization.mapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
            JsonNode expires = payload == null ? null : payload.get("exp");
            return expires != null && expires.canConvertToLong()
                    ? Instant.ofEpochSecond(expires.asLong()).toString()
                    : null;
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean isPast(String value) {
        Instant instant = parseInstant(value);
        return instant != null && instant.isBefore(Instant.now());
    }

    private static Instant parseInstant(String value) {
        if (StringUtil.isBlank(value)) {
            return null;
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException e) {
            try {
                return Instant.parse(value);
            } catch (DateTimeParseException ignored) {
                return null;
            }
        }
    }

    private static String requireId(String id, String what) {
        if (StringUtil.isBlank(id)) {
            throw error(SC_BAD_GATEWAY, "The EUDI Hub returned a %s without an ID.".formatted(what));
        }
        return id;
    }

    private AuthenticationExecutionModel findAuthenticatorExecution() {
        AuthenticationFlowModel flow = realm.getFlowByAlias(OID4VPUserAuthEndpointBase.OID4VP_AUTH_FLOW);
        if (flow == null) {
            throw error(SC_CONFLICT, "The realm has no 'oid4vp auth' flow.");
        }

        List<AuthenticationExecutionModel> executions = realm.getAuthenticationExecutionsStream(flow.getId())
                .filter(execution -> OID4VPAuthenticatorFactory.PROVIDER_ID.equals(execution.getAuthenticator()))
                .toList();
        if (executions.size() != 1) {
            throw error(SC_CONFLICT, "The 'oid4vp auth' flow must contain exactly one OpenID4VP authenticator.");
        }
        return executions.getFirst();
    }

    private AuthenticatorConfigModel authenticatorConfig(AuthenticationExecutionModel execution) {
        return StringUtil.isBlank(execution.getAuthenticatorConfig())
                ? null
                : realm.getAuthenticatorConfigById(execution.getAuthenticatorConfig());
    }

    private AuthenticatorConfigModel authenticatorConfigForWrite(AuthenticationExecutionModel execution) {
        AuthenticatorConfigModel config = authenticatorConfig(execution);
        if (config != null) {
            return config;
        }

        config = new AuthenticatorConfigModel();
        config.setAlias("OpenID4VP Authenticator Config (%s)".formatted(execution.getId()));
        config.setConfig(new LinkedHashMap<>());
        config = realm.addAuthenticatorConfig(config);

        execution.setAuthenticatorConfig(config.getId());
        realm.updateAuthenticatorExecution(execution);
        return config;
    }

    private void configurePresentationRegistrationCertificate(String targetId, String certificate) {
        AuthenticationExecutionModel execution = findAuthenticatorExecution();
        AuthenticatorConfigModel config = authenticatorConfigForWrite(execution);
        Map<String, String> updated = new LinkedHashMap<>();
        if (config.getConfig() != null) {
            updated.putAll(config.getConfig());
        }

        if (StringUtil.isBlank(targetId) || "global".equals(targetId)) {
            updated.put(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG, certificate);
        } else {
            updated.put(
                    OID4VPAuthenticatorFactory.PROFILES_CONFIG,
                    updateProfileRegistrationCertificate(
                            updated.get(OID4VPAuthenticatorFactory.PROFILES_CONFIG), targetId, certificate));
        }

        config.setConfig(updated);
        realm.updateAuthenticatorConfig(config);
    }

    private static String updateProfileRegistrationCertificate(
            String profilesJson, String profileId, String certificate) {
        if (StringUtil.isBlank(profilesJson)) {
            throw error(SC_CONFLICT, "The realm does not configure explicit OpenID4VP authentication profiles.");
        }

        try {
            JsonNode profiles = JsonSerialization.mapper.readTree(profilesJson);
            if (profiles == null || !profiles.isArray()) {
                throw error(SC_CONFLICT, "The realm's OpenID4VP authentication profiles are invalid.");
            }
            for (JsonNode profile : profiles) {
                if (profile.isObject() && profileId.equals(text(profile.get("id")))) {
                    ((ObjectNode) profile).put("registrationCertificate", certificate);
                    return JsonSerialization.mapper
                            .writerWithDefaultPrettyPrinter()
                            .writeValueAsString(profiles);
                }
            }
        } catch (IOException e) {
            logger.error("Could not update the OpenID4VP authentication profiles.", e);
            throw error(SC_CONFLICT, "The realm's OpenID4VP authentication profiles are invalid.");
        }

        throw error(SC_CONFLICT, "The selected OpenID4VP authentication profile no longer exists.");
    }

    private String issuerInfoCertificate() {
        String rawValue = realm.getAttribute(OID4VCIssuerWellKnownProvider.ISSUER_INFO_ATTR);
        if (StringUtil.isBlank(rawValue)) {
            return null;
        }

        try {
            JsonNode issuerInfo = JsonSerialization.mapper.readTree(rawValue);
            if (issuerInfo != null && issuerInfo.isArray()) {
                for (JsonNode entry : issuerInfo) {
                    if (entry.isObject() && "registration_cert".equals(text(entry.get("format")))) {
                        String data = text(entry.get("data"));
                        if (StringUtil.isNotBlank(data)) {
                            return data;
                        }
                    }
                }
            }
        } catch (IOException e) {
            logger.warnf(e, "Could not parse the realm's issuer_info attribute.");
        }
        return null;
    }

    private void configureIssuerInfo(String certificate) {
        ArrayNode issuerInfo;
        String rawValue = realm.getAttribute(OID4VCIssuerWellKnownProvider.ISSUER_INFO_ATTR);
        if (StringUtil.isBlank(rawValue)) {
            issuerInfo = JsonSerialization.mapper.createArrayNode();
        } else {
            try {
                JsonNode parsed = JsonSerialization.mapper.readTree(rawValue);
                issuerInfo = parsed != null && parsed.isArray()
                        ? (ArrayNode) parsed
                        : JsonSerialization.mapper.createArrayNode();
            } catch (IOException e) {
                logger.warnf(e, "Replacing the realm's invalid issuer_info attribute.");
                issuerInfo = JsonSerialization.mapper.createArrayNode();
            }
        }

        boolean replaced = false;
        for (JsonNode entry : issuerInfo) {
            if (entry.isObject() && "registration_cert".equals(text(entry.get("format")))) {
                ((ObjectNode) entry).put("data", certificate);
                replaced = true;
            }
        }
        if (!replaced) {
            ObjectNode entry = JsonSerialization.mapper.createObjectNode();
            entry.put("format", "registration_cert");
            entry.put("data", certificate);
            issuerInfo.add(entry);
        }

        try {
            realm.setAttribute(
                    OID4VCIssuerWellKnownProvider.ISSUER_INFO_ATTR,
                    JsonSerialization.mapper.writeValueAsString(issuerInfo));
        } catch (IOException e) {
            logger.error("Could not update the realm's issuer_info attribute.", e);
            throw error(SC_INTERNAL_SERVER_ERROR, "Could not configure the registration certificate.");
        }
    }

    private List<CredentialRequest> listCredentialRequests(String token, String organizationId, String environment) {
        CredentialRequestPage page =
                hub.get(token, credentialRequestsUri(organizationId, environment), CredentialRequestPage.class);
        return page.items() == null
                ? List.of()
                : page.items().stream().filter(Objects::nonNull).toList();
    }

    private List<CredentialIssuance> listCredentialIssuances(String token, String organizationId, String environment) {
        CredentialIssuancePage page =
                hub.get(token, credentialIssuancesUri(organizationId, environment), CredentialIssuancePage.class);
        return page.items() == null
                ? List.of()
                : page.items().stream().filter(Objects::nonNull).toList();
    }

    private List<RegistrationCertificate> listRegistrationCertificates(
            String token, String organizationId, String environment) {
        RegistrationCertificatePage page = hub.get(
                token, registrationCertificatesUri(organizationId, environment), RegistrationCertificatePage.class);
        return page.items() == null
                ? List.of()
                : page.items().stream().filter(Objects::nonNull).toList();
    }

    private URI credentialRequestsUri(String organizationId) {
        return urlBuilder()
                .path("/v1/organizations")
                .segment(organizationId)
                .path("/credential-requests")
                .build();
    }

    private URI credentialRequestsUri(String organizationId, String environment) {
        return KeycloakUriBuilder.fromUri(credentialRequestsUri(organizationId).toString())
                .queryParam("environment", environment)
                .queryParam("limit", 100)
                .build();
    }

    private URI credentialIssuancesUri(String organizationId) {
        return urlBuilder()
                .path("/v1/organizations")
                .segment(organizationId)
                .path("/credential-issuances")
                .build();
    }

    private URI credentialIssuancesUri(String organizationId, String environment) {
        return KeycloakUriBuilder.fromUri(credentialIssuancesUri(organizationId).toString())
                .queryParam("environment", environment)
                .queryParam("limit", 100)
                .build();
    }

    private URI registrationCertificatesUri(String organizationId) {
        return urlBuilder()
                .path("/v1/organizations")
                .segment(organizationId)
                .path("/registration-certificates")
                .build();
    }

    private URI registrationCertificatesUri(String organizationId, String environment) {
        return KeycloakUriBuilder.fromUri(
                        registrationCertificatesUri(organizationId).toString())
                .queryParam("environment", environment)
                .queryParam("limit", 100)
                .build();
    }

    private URI registrationCertificateDownloadUri(String organizationId, String certificateId) {
        return KeycloakUriBuilder.fromUri(
                        registrationCertificatesUri(organizationId).toString())
                .segment(certificateId)
                .path("/download")
                .build();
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

    private record ResolvedCredentialRequest(CredentialRequest request, boolean reused) {}

    private record IssuedRegistrationCertificate(String jwt, RegistrationCertificate certificate, boolean reused) {}

    private record RegistrationMetadata(
            String name,
            String supportUri,
            String infoUri,
            String privacyPolicy,
            Identifier identifier,
            List<LocalizedText> serviceDescription,
            List<LocalizedText> purpose) {}

    /** Lists access certificates for an organization in the requested environment. */
    private List<AccessCertificate> listAccessCertificates(String token, String organizationId, String environment) {
        AccessCertificatePage page = hub.get(
                token,
                accessCertificatesUri(organizationId)
                        .queryParam("environment", environment)
                        .queryParam("limit", 100)
                        .build(),
                AccessCertificatePage.class);
        return page.items();
    }

    /** Retrieves the Hub details for an organization. */
    private OrganizationDetails getDetails(String token, String organizationId) {
        return hub.get(token, organizationUri(organizationId), OrganizationDetails.class);
    }

    /** Downloads the specified access certificate for key matching or reuse. */
    private byte[] downloadAccessCertificate(String token, String organizationId, AccessCertificate certificate) {
        return hub.download(token, accessCertificateDownloadUri(organizationId, certificate.id()));
    }

    /** Resolves the realm's configured OpenID4VP signing key. */
    private KeyWrapper getSigningKey() {
        try {
            // The discovery service only needs the session for this lookup; DCQL
            // capabilities are irrelevant here.
            return new VerifierDiscoveryService(session, null).getSigningKey(false);
        } catch (IllegalArgumentException | IllegalStateException e) {
            logger.error("Could not get the OpenID4VP signing key.", e);
            throw error(SC_CONFLICT, e.getMessage());
        }
    }

    /** Creates a certificate signing request for the signing key and requested name. */
    private static String createCertificateSigningRequest(KeyWrapper signingKey, String name) {
        if (signingKey == null || !(signingKey.getPrivateKey() instanceof PrivateKey privateKey)) {
            throw error(SC_INTERNAL_SERVER_ERROR, "The OpenID4VP signing key has no private key.");
        }
        if (!(signingKey.getPublicKey() instanceof PublicKey publicKey)) {
            throw error(SC_INTERNAL_SERVER_ERROR, "The OpenID4VP signing key has no public key.");
        }

        try {
            return ExtendedCertificateUtils.generateCsr(privateKey, publicKey, signingKey.getAlgorithm(), name);
        } catch (RuntimeException e) {
            logger.error("Could not create the certificate signing request.", e);
            throw error(SC_INTERNAL_SERVER_ERROR, "Could not create the certificate signing request.");
        }
    }

    /**
     * Verifies that a certificate received from the EUDI Hub is a valid X.509 certificate bound to
     * the OpenID4VP signing key, then wraps it in the result returned to the admin UI.
     */
    private static AccessCertificateResult toAccessCertificateResult(byte[] der, String name, KeyWrapper signingKey) {
        if (!(signingKey.getPublicKey() instanceof PublicKey publicKey)) {
            throw error(SC_INTERNAL_SERVER_ERROR, "The OpenID4VP signing key has no public key.");
        }

        X509Certificate certificate;
        try {
            certificate = CertificateUtil.parseCertificate(der);
        } catch (CertificateException | IllegalArgumentException e) {
            logger.error("The EUDI Hub returned a malformed access certificate.", e);
            throw error(
                    SC_BAD_GATEWAY,
                    "The EUDI Hub returned an access certificate that is not a valid X.509 certificate.");
        }

        try {
            CertificateUtil.validateAccessCertificate(certificate, publicKey);
        } catch (VerificationException e) {
            logger.error("The EUDI Hub returned an invalid access certificate.", e);
            throw error(SC_BAD_GATEWAY, e.getMessage());
        }

        return new AccessCertificateResult(Base64.getEncoder().encodeToString(der), name);
    }

    /** Returns the distinct support URIs reported in the organization's Hub details. */
    private static List<String> supportUris(OrganizationDetails details) {
        List<String> supportUris = details.contactInformation() == null
                ? null
                : details.contactInformation().supportUris();
        if (supportUris == null) {
            logger.debug("The EUDI Hub returned no contact information for an organization.");
            return List.of();
        }
        return supportUris.stream().filter(StringUtil::isNotBlank).distinct().toList();
    }

    /** Converts Hub environments to distinct options for the admin UI. */
    private static List<Environment> environmentOptions(OrganizationDetails details) {
        if (details.environments() == null) {
            logger.debug("The EUDI Hub returned no environments for an organization.");
            return List.of();
        }
        return details.environments().stream()
                .filter(StringUtil::isNotBlank)
                .map(EudiHubService::parseEnvironment)
                .flatMap(Optional::stream)
                .distinct()
                .toList();
    }

    /** Resolves an environment reported by the Hub, ignoring values this version does not support. */
    private static Optional<Environment> parseEnvironment(String value) {
        try {
            return Optional.of(Environment.valueOf(value.toUpperCase(Locale.ROOT)));
        } catch (IllegalArgumentException e) {
            logger.debugf("Ignoring the EUDI Hub environment '%s' that this version does not support.", value);
            return Optional.empty();
        }
    }

    private KeycloakUriBuilder urlBuilder() {
        return KeycloakUriBuilder.fromUri(baseUrl);
    }

    private URI organizationUri(String organizationId) {
        return urlBuilder().path("/v1/organizations").segment(organizationId).build();
    }

    private KeycloakUriBuilder accessCertificatesUri(String organizationId) {
        return urlBuilder().path("/v1/organizations").segment(organizationId).path("/access-certificates");
    }

    private URI accessCertificateDownloadUri(String organizationId, String certificateId) {
        return accessCertificatesUri(organizationId)
                .segment(certificateId)
                .path("/download")
                .build();
    }

    private static WebApplicationException error(int status, String detail) {
        Response response = Response.status(status)
                .entity(new OAuth2ErrorRepresentation(OAuthErrorException.SERVER_ERROR, detail))
                .type(MediaType.APPLICATION_JSON_TYPE)
                .build();
        return new WebApplicationException(detail, response);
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
                throw error(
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
                    throw error(response.status(), "The EUDI Hub rejected the request.");
                }
                throw error(SC_BAD_GATEWAY, "The EUDI Hub returned an empty certificate response.");
            }
            if (payload.length > MAX_CERTIFICATE_RESPONSE_BYTES) {
                logger.warnf(
                        "The EUDI Hub certificate response exceeded the maximum of %s bytes.",
                        MAX_CERTIFICATE_RESPONSE_BYTES);
                throw error(SC_BAD_GATEWAY, "The EUDI Hub returned a certificate response that is too large.");
            }
            if (isErrorStatus(response.status())) {
                logger.debugf(
                        "The EUDI Hub responded with HTTP status %s while downloading a certificate.",
                        response.status());
                throw error(response.status(), problemDetail(new String(payload, StandardCharsets.UTF_8)));
            }
            return payload;
        }

        private static <T> T readJson(JsonResponse response, Class<T> responseType) throws IOException {
            if (isErrorStatus(response.status())) {
                logger.debugf("The EUDI Hub responded with HTTP status %s.", response.status());
                throw error(response.status(), problemDetail(response.body()));
            }
            return JsonSerialization.mapper.readValue(response.body(), responseType);
        }

        private static WebApplicationException jsonFailure(IOException cause) {
            logger.error("The EUDI Hub could not be reached or answered with invalid JSON.", cause);
            return error(SC_BAD_GATEWAY, "The EUDI Hub could not be reached or answered with invalid JSON.");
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
