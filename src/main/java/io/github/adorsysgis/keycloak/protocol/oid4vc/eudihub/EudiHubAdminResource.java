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
import java.util.List;
import org.jboss.logging.Logger;
import org.keycloak.OAuthErrorException;
import org.keycloak.constants.OID4VCIConstants;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.oid4vci.CredentialScopeModel;
import org.keycloak.protocol.oid4vc.model.CredentialBuildConfig;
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
    private final EudiHubRealmConfigurator realmConfigurator;
    private final RegistrationCertificateTargets registrationCertificateTargets;

    public EudiHubAdminResource(RealmModel realm, AdminPermissionEvaluator auth, EudiHubService service) {
        this.realm = realm;
        this.auth = auth;
        this.service = service;
        this.realmConfigurator = service.realmConfigurator();
        this.registrationCertificateTargets = new RegistrationCertificateTargets();
    }

    @POST
    @Path("organizations")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response organizations(OrganizationsRequest request) {
        auth.realm().requireViewRealm();
        requireBody(request);
        requireToken(request.token());
        return Response.ok(new OrganizationsResponse(service.listOrganizations(request.token())))
                .build();
    }

    @POST
    @Path("access-certificate")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response accessCertificate(AccessCertificateRequest request) {
        auth.realm().requireManageRealm();
        requireBody(request);
        requireToken(request.token());
        requireOrganizationId(request.organizationId());

        AuthenticationExecutionModel execution = realmConfigurator.authenticatorExecution();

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
        realmConfigurator.configureAccessCertificate(execution, result.accessCertificate());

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
        requireBody(request);
        requireToken(request.token());
        requireOrganizationId(request.organizationId());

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

    private static void requireBody(Object request) {
        if (request == null) {
            throw badRequest("The request body is required.");
        }
    }

    private static void requireToken(String token) {
        if (StringUtil.isBlank(token)) {
            throw badRequest("The portal access token is required.");
        }
    }

    private static void requireOrganizationId(String organizationId) {
        if (StringUtil.isBlank(organizationId)) {
            throw badRequest("The organization ID is required.");
        }
    }

    private static BadRequestException badRequest(String description) {
        return new BadRequestException(
                EudiHubErrors.response(Response.Status.BAD_REQUEST, OAuthErrorException.INVALID_REQUEST, description));
    }

    private static BadRequestException badRequest(String description, Throwable cause) {
        return new BadRequestException(
                EudiHubErrors.response(Response.Status.BAD_REQUEST, OAuthErrorException.INVALID_REQUEST, description),
                cause);
    }

    /** Discovery of the registration certificate targets configured in the realm. */
    private final class RegistrationCertificateTargets {

        RegistrationTargetsResponse list() {
            List<RegistrationTarget> presentation;
            try {
                presentation = presentationTargets();
            } catch (WebApplicationException | IllegalArgumentException | IllegalStateException e) {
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

            List<RegistrationTarget> targets;
            try {
                targets = presentationTargets();
            } catch (IllegalStateException e) {
                throw EudiHubErrors.exception(
                        Response.Status.CONFLICT.getStatusCode(),
                        "The realm's OpenID4VP authentication profiles are invalid.");
            }
            String requestedId = targetId.trim();
            return targets.stream()
                    .filter(target -> target.id().equals(requestedId))
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException(
                            "The selected OpenID4VP authentication profile no longer exists."));
        }

        private List<RegistrationTarget> presentationTargets() {
            AuthenticationExecutionModel execution = realmConfigurator.authenticatorExecution();
            AuthenticatorConfigModel config = realmConfigurator.authenticatorConfig(execution);

            OID4VPProfileConfig profileConfig = OID4VPProfileConfig.resolve(realm.getId(), config);
            List<AuthenticationProfile> profiles = profileConfig.getProfiles();
            List<HubCredential> globalCredentials = RegistrationCredentials.merge(profiles.stream()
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
                            RegistrationCredentials.merge(hubCredentials(profile))));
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
                    RegistrationCredentials.merge(credentials));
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
