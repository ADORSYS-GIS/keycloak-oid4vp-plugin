package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.AccessCertificateRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.AccessCertificateResult;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.OrganizationsRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.OrganizationsResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationCertificateRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationKind;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationTarget;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationTargetsResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.HubCredential;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.OID4VPUserAuthEndpointBase;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.authenticator.OID4VPAuthenticatorFactory;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.profile.AuthenticationProfile;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.profile.CredentialRequirement;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.profile.OID4VPProfileConfig;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jboss.logging.Logger;
import org.keycloak.OAuthErrorException;
import org.keycloak.constants.OID4VCIConstants;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.oid4vci.CredentialScopeModel;
import org.keycloak.protocol.oid4vc.model.CredentialBuildConfig;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.utils.StringUtil;

/**
 * Realm admin sub-resource at {@code /admin/realms/{realm}/eudi-hub}.
 *
 * <p>The admin console calls this endpoint instead of the EUDI Hub directly, because the EUDI Hub
 * only allows its own portal origin through CORS. The portal access token is sent in the request
 * body and used only for the upstream request.
 */
public class EudiHubAdminResource {

    private static final Logger logger = Logger.getLogger(EudiHubAdminResource.class);

    private final RealmModel realm;
    private final AdminPermissionEvaluator auth;
    private final EudiHubService service;
    private final RegistrationCertificateTargets registrationCertificateTargets;

    public EudiHubAdminResource(RealmModel realm, AdminPermissionEvaluator auth, EudiHubService service) {
        this.realm = realm;
        this.auth = auth;
        this.service = service;
        this.registrationCertificateTargets = new RegistrationCertificateTargets();
    }

    @POST
    @Path("organizations")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response organizations(OrganizationsRequest request) {
        auth.realm().requireViewRealm();
        if (request == null) {
            throw badRequest("The request body is required.");
        }
        if (StringUtil.isBlank(request.token())) {
            throw badRequest("The portal access token is required.");
        }
        return Response.ok(new OrganizationsResponse(service.listOrganizations(request.token())))
                .build();
    }

    @POST
    @Path("access-certificate")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response accessCertificate(AccessCertificateRequest request) {
        auth.realm().requireManageRealm();
        if (request == null) {
            throw badRequest("The request body is required.");
        }
        if (StringUtil.isBlank(request.token())) {
            throw badRequest("The portal access token is required.");
        }
        if (StringUtil.isBlank(request.organizationId())) {
            throw badRequest("The organization ID is required.");
        }

        AuthenticationExecutionModel execution = resolveAuthenticatorExecution();

        logger.debugf(
                "Requesting EUDI Hub access certificate for organization %s in the %s environment",
                request.organizationId(), request.environment());

        AccessCertificateResult result;
        try {
            result = service.requestAccessCertificate(
                    request.token(),
                    request.organizationId(),
                    request.environment(),
                    request.supportUri(),
                    request.name());
        } catch (IllegalArgumentException e) {
            throw badRequest(e.getMessage(), e);
        }

        logger.debug("EUDI Hub returned an access certificate; storing it in the OpenID4VP authenticator");
        configureAccessCertificate(execution, result.accessCertificate());

        return Response.ok(result).build();
    }

    @GET
    @Path("registration-certificate/targets")
    @Produces(MediaType.APPLICATION_JSON)
    public Response registrationCertificateTargets() {
        auth.realm().requireViewRealm();
        return Response.ok(registrationCertificateTargets.list()).build();
    }

    @POST
    @Path("registration-certificate")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response registrationCertificate(RegistrationCertificateRequest request) {
        auth.realm().requireManageRealm();
        if (request == null) {
            throw badRequest("The request body is required.");
        }
        if (StringUtil.isBlank(request.token())) {
            throw badRequest("The portal access token is required.");
        }
        if (StringUtil.isBlank(request.organizationId())) {
            throw badRequest("The organization ID is required.");
        }

        logger.debugf(
                "Requesting EUDI Hub %s registration certificate for organization %s in the %s environment",
                request.type(), request.organizationId(), request.environment());

        try {
            RegistrationTarget target = registrationCertificateTargets.resolve(request.type(), request.targetId());
            return Response.ok(service.requestRegistrationCertificate(request, target))
                    .build();
        } catch (IllegalArgumentException e) {
            throw badRequest(e.getMessage(), e);
        }
    }

    /**
     * Resolves the OpenID4VP authenticator in the realm's {@code oid4vp auth} flow before any
     * certificate is requested, so the Hub is not asked for a certificate that cannot be stored.
     */
    private AuthenticationExecutionModel resolveAuthenticatorExecution() {
        AuthenticationFlowModel flow = realm.getFlowByAlias(OID4VPUserAuthEndpointBase.OID4VP_AUTH_FLOW);
        if (flow == null) {
            throw new WebApplicationException(error(
                    Response.Status.CONFLICT,
                    OAuthErrorException.SERVER_ERROR,
                    "The realm has no 'oid4vp auth' flow."));
        }

        List<AuthenticationExecutionModel> executions = realm.getAuthenticationExecutionsStream(flow.getId())
                .filter(candidate -> OID4VPAuthenticatorFactory.PROVIDER_ID.equals(candidate.getAuthenticator()))
                .toList();
        if (executions.size() != 1) {
            throw new WebApplicationException(error(
                    Response.Status.CONFLICT,
                    OAuthErrorException.SERVER_ERROR,
                    "The 'oid4vp auth' flow must contain exactly one OpenID4VP authenticator."));
        }

        return executions.getFirst();
    }

    /**
     * Overrides the {@code accessCertificate} of the OpenID4VP authenticator in the realm's
     * {@code oid4vp auth} flow, creating and attaching an authenticator configuration when needed.
     */
    private void configureAccessCertificate(AuthenticationExecutionModel execution, String certificate) {
        AuthenticatorConfigModel config = Optional.ofNullable(execution.getAuthenticatorConfig())
                .map(realm::getAuthenticatorConfigById)
                .orElse(null);

        if (config == null) {
            config = new AuthenticatorConfigModel();
            config.setAlias("OpenID4VP Authenticator Config (%s)".formatted(execution.getId()));
            config.setConfig(new LinkedHashMap<>());
            config = realm.addAuthenticatorConfig(config);

            execution.setAuthenticatorConfig(config.getId());
            realm.updateAuthenticatorExecution(execution);
        }

        Map<String, String> updated = new LinkedHashMap<>();
        if (config.getConfig() != null) {
            updated.putAll(config.getConfig());
        }

        updated.put(OID4VPAuthenticatorFactory.ACCESS_CERTIFICATE_CONFIG, certificate);
        config.setConfig(updated);
        realm.updateAuthenticatorConfig(config);
    }

    private static BadRequestException badRequest(String description) {
        return new BadRequestException(
                error(Response.Status.BAD_REQUEST, OAuthErrorException.INVALID_REQUEST, description));
    }

    private static BadRequestException badRequest(String description, Throwable cause) {
        return new BadRequestException(
                error(Response.Status.BAD_REQUEST, OAuthErrorException.INVALID_REQUEST, description), cause);
    }

    private static Response error(Response.Status status, String error, String detail) {
        return Response.status(status)
                .entity(new OAuth2ErrorRepresentation(error, detail))
                .type(MediaType.APPLICATION_JSON_TYPE)
                .build();
    }

    /** Discovery of the registration certificate targets configured in the realm. */
    private final class RegistrationCertificateTargets {

        RegistrationTargetsResponse list() {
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

        RegistrationTarget resolve(RegistrationKind kind, String targetId) {
            if (kind == null) {
                throw new IllegalArgumentException(
                        "The registration certificate type must be either 'presentation' or 'issuance'.");
            }
            if (StringUtil.isBlank(targetId)) {
                throw new IllegalArgumentException("The target ID is required.");
            }

            if (kind == RegistrationKind.ISSUANCE) {
                return issuerTarget();
            }

            List<RegistrationTarget> targets = presentationTargets();
            String requestedId = targetId.trim();
            return targets.stream()
                    .filter(target -> target.id().equals(requestedId))
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException(
                            "The selected OpenID4VP authentication profile no longer exists."));
        }

        private List<RegistrationTarget> presentationTargets() {
            AuthenticationExecutionModel execution = resolveAuthenticatorExecution();
            AuthenticatorConfigModel config = authenticatorConfig(execution);
            Map<String, String> rawConfig = OID4VPAuthenticatorFactory.normalizeTextConfigValues(config);

            OID4VPProfileConfig profileConfig = OID4VPProfileConfig.resolve(realm.getId(), config);
            List<AuthenticationProfile> profiles = profileConfig.getProfiles();
            List<HubCredential> globalCredentials = EudiHubService.mergeCredentials(profiles.stream()
                    .flatMap(profile -> hubCredentials(profile).stream())
                    .toList());

            List<RegistrationTarget> targets = new ArrayList<>();
            targets.add(new RegistrationTarget(
                    RegistrationTarget.GLOBAL_ID,
                    RegistrationKind.PRESENTATION,
                    RegistrationTarget.GLOBAL_LABEL,
                    globalCredentials));

            // A profile-level certificate only takes effect when explicit profiles are configured.
            if (profileConfig.hasExplicitProfiles()) {
                for (AuthenticationProfile profile : profiles) {
                    targets.add(new RegistrationTarget(
                            profile.getId(),
                            RegistrationKind.PRESENTATION,
                            StringUtil.isBlank(profile.getDescription()) ? profile.getId() : profile.getDescription(),
                            EudiHubService.mergeCredentials(hubCredentials(profile))));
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
                    .map(scope -> new HubCredential(
                            scope.getFormat(), CredentialBuildConfig.resolveCredentialType(scope), null))
                    .filter(credential ->
                            StringUtil.isNotBlank(credential.format()) && StringUtil.isNotBlank(credential.type()))
                    .toList();
            return new RegistrationTarget(
                    RegistrationTarget.ISSUER_ID,
                    RegistrationKind.ISSUANCE,
                    RegistrationTarget.ISSUER_LABEL,
                    EudiHubService.mergeCredentials(credentials));
        }

        private AuthenticatorConfigModel authenticatorConfig(AuthenticationExecutionModel execution) {
            return StringUtil.isBlank(execution.getAuthenticatorConfig())
                    ? null
                    : realm.getAuthenticatorConfigById(execution.getAuthenticatorConfig());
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
    }
}
