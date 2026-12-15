package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.adorsysgis.keycloak.protocol.oid4vc.BaseKeycloakTest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.EudiHubClientProvider.DownloadResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.EudiHubService.HubClient;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Organization;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.OrganizationsResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationCertificateRequest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationCertificateResult;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationKind;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationTarget;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationTargetsResponse;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.HubCredential;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.Identifier;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.LocalizedText;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationDetails;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationSummary;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.authenticator.OID4VPAuthenticatorFactory;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.utils.OpenId4VpConstants;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.WebApplicationException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.apache.http.HttpHeaders;
import org.apache.http.HttpStatus;
import org.apache.http.client.entity.UrlEncodedFormEntity;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.entity.ContentType;
import org.apache.http.entity.StringEntity;
import org.apache.http.message.BasicNameValuePair;
import org.apache.http.util.EntityUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.keycloak.OAuth2Constants;
import org.keycloak.OAuthErrorException;
import org.keycloak.VCFormat;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.constants.OID4VCIConstants;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.models.oid4vci.CredentialScopeModel;
import org.keycloak.protocol.oid4vc.issuance.OID4VCIssuerWellKnownProvider;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticationExecutionRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.util.JsonSerialization;

/** End-to-end coverage of the EUDI Hub admin endpoints with a real Keycloak container. */
@SuppressWarnings("SameParameterValue")
class EudiHubAdminEndpointTest extends BaseKeycloakTest {

    private static final String AUTH_CONFIG_ID = "oid4vp-auth-config-id";
    private static final String OID4VP_AUTH_FLOW = "oid4vp auth";
    private static final String REALM_WITHOUT_OID4VP_FLOW = "master";

    @Test
    void listsOrganizationsThroughTheAdminEndpoint() throws Exception {
        String token = "organizations-" + UUID.randomUUID();
        HttpResult result = post("organizations", Map.of("token", token));

        assertEquals(HttpStatus.SC_OK, result.status());
        OrganizationsResponse actual = JsonSerialization.mapper.treeToValue(result.body(), OrganizationsResponse.class);
        OrganizationsResponse expected = new OrganizationsResponse(List.of(stubOrganization(token)));

        assertEquals(expected, actual);
    }

    @Test
    void passesPortalTokenUnchangedThroughBothHubRequests() throws Exception {
        String token = StubEudiHubClientProvider.TOKEN_PASSTHROUGH_TOKEN;
        HttpResult result = post("organizations", Map.of("token", token));

        assertEquals(HttpStatus.SC_OK, result.status());
        OrganizationsResponse actual = JsonSerialization.mapper.treeToValue(result.body(), OrganizationsResponse.class);
        OrganizationsResponse expected = new OrganizationsResponse(List.of(stubOrganization(token)));

        assertEquals(expected, actual);
    }

    @Test
    void rejectsOrganizationRequestsWithoutViewRealmPermission() throws Exception {
        UnprivilegedAdmin user = createUnprivilegedAdmin();
        try {
            HttpResult result = post("organizations", Map.of("token", "organizations-forbidden"), userToken(user));
            assertEquals(HttpStatus.SC_FORBIDDEN, result.status());
        } finally {
            deleteUnprivilegedAdmin(user);
        }
    }

    @Test
    void rejectsCertificateRequestsWithoutManageRealmPermission() throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        UnprivilegedAdmin user = createUnprivilegedAdmin();
        try {
            HttpResult result = post(
                    "access-certificate",
                    certificateRequest(
                            StubEudiHubClientProvider.CREATE_TOKEN_PREFIX + "forbidden-" + UUID.randomUUID(),
                            "Forbidden Request"),
                    userToken(user));

            assertEquals(HttpStatus.SC_FORBIDDEN, result.status());
            assertEquals(originalConfig, authenticatorConfig().getConfig());
        } finally {
            deleteUnprivilegedAdmin(user);
        }
    }

    @Test
    void createsCertificateAndStoresItInTheAuthenticatorConfiguration() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            HttpResult result = post(
                    "access-certificate",
                    Map.of(
                            "token", StubEudiHubClientProvider.CREATE_TOKEN_PREFIX + UUID.randomUUID(),
                            "organizationId", "stub-organization",
                            "environment", "sandbox",
                            "supportUri", "https://support.example.test",
                            "name", "Integration Test Certificate"));

            assertEquals(HttpStatus.SC_OK, result.status());
            String certificate = result.body().path("accessCertificate").asText();
            assertFalse(certificate.isBlank());
            AuthenticatorConfigRepresentation updated = authenticatorConfig();
            assertEquals(certificate, updated.getConfig().get(OID4VPAuthenticatorFactory.ACCESS_CERTIFICATE_CONFIG));
            assertEquals(
                    "https://credentials.example.com/identity_credential,https://example.com/vct-alt",
                    updated.getConfig().get(OID4VPAuthenticatorFactory.CREDENTIAL_TYPES_CONFIG));
            assertEquals(
                    "Integration Test Certificate", result.body().path("name").asText());
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void reusesTheCertificateReturnedByTheHubWhenTheSigningKeyAlreadyHasOne() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            HttpResult result = post(
                    "access-certificate",
                    Map.of(
                            "token", StubEudiHubClientProvider.DUPLICATE_TOKEN_PREFIX + UUID.randomUUID(),
                            "organizationId", "stub-organization",
                            "environment", "sandbox",
                            "supportUri", "https://support.example.test",
                            "name", "Duplicate Request"));

            assertEquals(HttpStatus.SC_OK, result.status());
            String certificate = result.body().path("accessCertificate").asText();
            assertFalse(certificate.isBlank());
            assertEquals(
                    certificate,
                    authenticatorConfig().getConfig().get(OID4VPAuthenticatorFactory.ACCESS_CERTIFICATE_CONFIG));
            assertEquals("Existing Stub Certificate", result.body().path("name").asText());
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void propagatesNonConflictHubFailuresWithoutAttemptingCertificateRecovery() throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        HttpResult result = post(
                "access-certificate",
                Map.of(
                        "token", StubEudiHubClientProvider.UPSTREAM_FAILURE_TOKEN_PREFIX + UUID.randomUUID(),
                        "organizationId", "stub-organization",
                        "environment", "sandbox",
                        "supportUri", "https://support.example.test",
                        "name", "Unavailable Hub"));

        OAuth2ErrorRepresentation error = result.error();
        assertEquals(HttpStatus.SC_SERVICE_UNAVAILABLE, result.status());
        assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
        assertEquals("Stub Hub unavailable", error.getErrorDescription());
        assertEquals(originalConfig, authenticatorConfig().getConfig());
    }

    @Test
    void rejectsACertificateThatDoesNotMatchTheSigningKey() throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        HttpResult result = post(
                "access-certificate",
                certificateRequest(
                        StubEudiHubClientProvider.MISMATCHED_CERTIFICATE_TOKEN_PREFIX + UUID.randomUUID(),
                        "Mismatched Certificate"));

        OAuth2ErrorRepresentation error = result.error();
        assertEquals(HttpStatus.SC_BAD_GATEWAY, result.status());
        assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
        assertEquals("The access certificate does not match the OpenID4VP signing key.", error.getErrorDescription());
        assertEquals(originalConfig, authenticatorConfig().getConfig());
    }

    @Test
    void rejectsAMalformedCertificateFromTheHub() throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        HttpResult result = post(
                "access-certificate",
                certificateRequest(
                        StubEudiHubClientProvider.MALFORMED_CERTIFICATE_TOKEN_PREFIX + UUID.randomUUID(),
                        "Malformed Certificate"));

        OAuth2ErrorRepresentation error = result.error();
        assertEquals(HttpStatus.SC_BAD_GATEWAY, result.status());
        assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
        assertEquals(
                "The EUDI Hub returned an access certificate that is not a valid X.509 certificate.",
                error.getErrorDescription());
        assertEquals(originalConfig, authenticatorConfig().getConfig());
    }

    @Test
    void propagatesConflictWhenNoCertificateMatchesTheSigningKey() throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        HttpResult result = post(
                "access-certificate",
                certificateRequest(
                        StubEudiHubClientProvider.DUPLICATE_NO_MATCH_TOKEN_PREFIX + UUID.randomUUID(), "No Match"));

        OAuth2ErrorRepresentation error = result.error();
        assertEquals(HttpStatus.SC_CONFLICT, result.status());
        assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
        assertEquals("The Hub already has a certificate for this key", error.getErrorDescription());
        assertEquals(originalConfig, authenticatorConfig().getConfig());
    }

    @ParameterizedTest
    @CsvSource({
        StubEudiHubClientProvider.DUPLICATE_REVOKED_TOKEN_PREFIX + ", revoked",
        StubEudiHubClientProvider.DUPLICATE_EXPIRED_TOKEN_PREFIX + ", expired"
    })
    void conflictsWhenTheMatchingHubCertificateIsNotValid(String tokenPrefix, String status) throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        HttpResult result = post(
                "access-certificate",
                certificateRequest(tokenPrefix + UUID.randomUUID(), "Invalid Existing Certificate"));

        OAuth2ErrorRepresentation error = result.error();
        assertEquals(HttpStatus.SC_CONFLICT, result.status());
        assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
        assertEquals(
                "The EUDI Hub already has a certificate for the current OpenID4VP signing key that is not valid (status: %s); rotate the signing key and request again."
                        .formatted(status),
                error.getErrorDescription());
        assertEquals(originalConfig, authenticatorConfig().getConfig());
    }

    @Test
    void propagatesConflictWhenDuplicateRecoveryReturnsAMalformedCertificate() throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        HttpResult result = post(
                "access-certificate",
                certificateRequest(
                        StubEudiHubClientProvider.DUPLICATE_MALFORMED_TOKEN_PREFIX + UUID.randomUUID(),
                        "Malformed Existing Certificate"));

        OAuth2ErrorRepresentation error = result.error();
        assertEquals(HttpStatus.SC_CONFLICT, result.status());
        assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
        assertEquals("The Hub already has a certificate for this key", error.getErrorDescription());
        assertEquals(originalConfig, authenticatorConfig().getConfig());
    }

    @Test
    void createsAuthenticatorConfigWhenTheFlowExecutionHasNone() throws Exception {
        // The plugin auto-creates this flow with a single, configless OpenID4VP execution.
        List<AuthenticationExecutionInfoRepresentation> executions =
                realm(TEST_REALM_V2_NAME).flows().getExecutions(OID4VP_AUTH_FLOW);
        assertEquals(1, executions.size());
        AuthenticationExecutionInfoRepresentation execution = executions.getFirst();
        assertEquals(OID4VPAuthenticatorFactory.PROVIDER_ID, execution.getProviderId());
        assertNull(execution.getAuthenticationConfig());

        try {
            HttpResult result = postToRealm(
                    TEST_REALM_V2_NAME,
                    "access-certificate",
                    certificateRequest(
                            StubEudiHubClientProvider.CREATE_TOKEN_PREFIX + "no-config-" + UUID.randomUUID(),
                            "New Authenticator Config"));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            String createdCertificate = result.body().path("accessCertificate").asText();
            AuthenticationExecutionRepresentation updatedExecution =
                    realm(TEST_REALM_V2_NAME).flows().getExecution(execution.getId());
            assertNotNull(updatedExecution.getAuthenticatorConfig());
            AuthenticatorConfigRepresentation createdConfig =
                    realm(TEST_REALM_V2_NAME).flows().getAuthenticatorConfig(updatedExecution.getAuthenticatorConfig());
            assertEquals(
                    createdCertificate,
                    createdConfig.getConfig().get(OID4VPAuthenticatorFactory.ACCESS_CERTIFICATE_CONFIG));
        } finally {
            String configId = realm(TEST_REALM_V2_NAME)
                    .flows()
                    .getExecution(execution.getId())
                    .getAuthenticatorConfig();
            if (configId != null) {
                realm(TEST_REALM_V2_NAME).flows().removeAuthenticatorConfig(configId);
            }
        }
    }

    @Test
    void rejectsFlowsWithMultipleOpenId4VpExecutions() throws Exception {
        String executionId = addConfiglessAuthenticatorExecution();
        try {
            HttpResult result = post(
                    "access-certificate",
                    certificateRequest(
                            StubEudiHubClientProvider.CREATE_TOKEN_PREFIX + "ambiguous-" + UUID.randomUUID(),
                            "Ambiguous Flow"));

            OAuth2ErrorRepresentation error = result.error();
            assertEquals(HttpStatus.SC_CONFLICT, result.status());
            assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
            assertEquals(
                    "The 'oid4vp auth' flow must contain exactly one OpenID4VP authenticator.",
                    error.getErrorDescription());
        } finally {
            removeExecutionAndAuthenticatorConfig(executionId);
        }
    }

    @Test
    void acceptsAHubCertificateResponseAtTheSizeLimit() {
        byte[] payload = new byte[HubClient.MAX_CERTIFICATE_RESPONSE_BYTES];

        assertArrayEquals(payload, HubClient.certificatePayload(new DownloadResponse(200, payload)));
    }

    @Test
    void rejectsAHubCertificateResponseAboveTheSizeLimit() {
        byte[] payload = new byte[HubClient.MAX_CERTIFICATE_RESPONSE_BYTES + 1];

        WebApplicationException exception = assertThrows(
                WebApplicationException.class, () -> HubClient.certificatePayload(new DownloadResponse(200, payload)));

        assertEquals(HttpStatus.SC_BAD_GATEWAY, exception.getResponse().getStatus());
        OAuth2ErrorRepresentation error =
                (OAuth2ErrorRepresentation) exception.getResponse().getEntity();
        assertEquals("The EUDI Hub returned a certificate response that is too large.", error.getErrorDescription());
    }

    @Test
    void doesNotRequestACertificateWhenTheRealmHasNoOpenId4VpFlow() throws Exception {
        assertFalse(
                realm(REALM_WITHOUT_OID4VP_FLOW).flows().getFlows().stream()
                        .anyMatch(flow -> OID4VP_AUTH_FLOW.equals(flow.getAlias())),
                "The test realm must not have an 'oid4vp auth' flow");

        // This token makes the Hub request fail with a 503, so a 409 proves the endpoint rejected the
        // request before calling requestAccessCertificate.
        HttpResult result = postToRealm(
                REALM_WITHOUT_OID4VP_FLOW,
                "access-certificate",
                certificateRequest(
                        StubEudiHubClientProvider.UPSTREAM_FAILURE_TOKEN_PREFIX + UUID.randomUUID(), "No Flow"),
                adminToken());

        OAuth2ErrorRepresentation error = result.error();
        assertEquals(HttpStatus.SC_CONFLICT, result.status());
        assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
        assertEquals("The realm has no 'oid4vp auth' flow.", error.getErrorDescription());
    }

    @Test
    void listsRegistrationCertificateTargetsFromConfiguredProfilesAndIssuerScopes() throws Exception {
        List<String> scopeNames = List.of("eudihub-target-a", "eudihub-target-b");
        try {
            createCredentialScope(scopeNames.get(0), "https://credentials.example.test/eudihub-a", VCFormat.SD_JWT_VC);
            createCredentialScope(scopeNames.get(1), "https://credentials.example.test/eudihub-b", VCFormat.SD_JWT_VC);

            HttpResult result = get("registration-certificate/targets");

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationTargetsResponse actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationTargetsResponse.class);
            List<HubCredential> defaultCredentials = List.of(
                    presentationCredential("https://credentials.example.com/identity_credential", "sub", "username"),
                    presentationCredential("https://example.com/vct-alt", "sub", "username"));
            List<HubCredential> pidCredentials =
                    List.of(presentationCredential("urn:eudi:pid:de:1", "given_name", "family_name", "birth_date"));
            List<HubCredential> globalCredentials =
                    List.of(defaultCredentials.get(0), defaultCredentials.get(1), pidCredentials.getFirst());

            assertEquals(
                    List.of(
                            new RegistrationTarget(
                                    RegistrationTarget.GLOBAL_ID,
                                    RegistrationKind.PRESENTATION,
                                    RegistrationTarget.GLOBAL_LABEL,
                                    globalCredentials),
                            new RegistrationTarget(
                                    "default", RegistrationKind.PRESENTATION, "default", defaultCredentials),
                            new RegistrationTarget(
                                    "stb-issuance",
                                    RegistrationKind.PRESENTATION,
                                    "Presentation during issuance (PID matched against the brokered SAFE user)",
                                    pidCredentials)),
                    actual.presentation());

            assertEquals(1, actual.issuance().size());
            RegistrationTarget issuance = actual.issuance().getFirst();
            assertEquals(RegistrationTarget.ISSUER_ID, issuance.id());
            assertEquals(RegistrationKind.ISSUANCE, issuance.kind());
            assertEquals(RegistrationTarget.ISSUER_LABEL, issuance.label());
            List<HubCredential> detectedCredentials = issuance.credentials().stream()
                    .filter(credential -> credential.type().startsWith("https://credentials.example.test/eudihub-"))
                    .toList();
            assertEquals(
                    List.of(
                            new HubCredential(VCFormat.SD_JWT_VC, "https://credentials.example.test/eudihub-a", null),
                            new HubCredential(VCFormat.SD_JWT_VC, "https://credentials.example.test/eudihub-b", null)),
                    detectedCredentials);
        } finally {
            removeCredentialScopes(scopeNames);
        }
    }

    @Test
    void createsPresentationRegistrationCertificateAndStoresItInTheAuthenticatorConfiguration() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            String token = "registration-create-" + UUID.randomUUID();
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            token,
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Integration Test Registration Certificate",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "created-registration-certificate", actual.expirationDate());
            assertEquals("Integration Test Registration Certificate", actual.name());
            assertEquals("sandbox", actual.environment());
            assertEquals("created-credential-request", actual.credentialRequestId());
            assertFalse(actual.reusedCredentialRequest());
            assertFalse(actual.reusedCertificate());
            assertNull(actual.credentialIssuanceIds());

            AuthenticatorConfigRepresentation updated = authenticatorConfig();
            assertEquals(jwt, updated.getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
            assertEquals(
                    original.getConfig().get(OID4VPAuthenticatorFactory.CREDENTIAL_TYPES_CONFIG),
                    updated.getConfig().get(OID4VPAuthenticatorFactory.CREDENTIAL_TYPES_CONFIG));
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void reusesExistingCredentialRequestAndRegistrationCertificate() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            String token = StubEudiHubClientProvider.REGISTRATION_REUSE_TOKEN_PREFIX + UUID.randomUUID();
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            token,
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Requested Name That Should Be Ignored",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "existing-registration-certificate", actual.expirationDate());
            assertEquals("Existing Stub Registration Certificate", actual.name());
            assertEquals("sandbox", actual.environment());
            assertEquals("existing-credential-request", actual.credentialRequestId());
            assertTrue(actual.reusedCredentialRequest());
            assertTrue(actual.reusedCertificate());
            assertNull(actual.credentialIssuanceIds());
            assertEquals(
                    jwt,
                    authenticatorConfig().getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void storesPresentationRegistrationCertificateInSelectedProfile() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            String token = "registration-profile-" + UUID.randomUUID();
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            token,
                            RegistrationKind.PRESENTATION,
                            "stb-issuance",
                            "Profile Registration Certificate",
                            List.of(presentationCredential(
                                    "urn:eudi:pid:de:1", "given_name", "family_name", "birth_date"))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "created-registration-certificate", actual.expirationDate());

            AuthenticatorConfigRepresentation updated = authenticatorConfig();
            assertNull(updated.getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
            assertEquals(original.getConfig().keySet(), updated.getConfig().keySet());
            for (Map.Entry<String, String> entry : original.getConfig().entrySet()) {
                if (!OID4VPAuthenticatorFactory.PROFILES_CONFIG.equals(entry.getKey())) {
                    assertEquals(entry.getValue(), updated.getConfig().get(entry.getKey()), entry.getKey());
                }
            }
            JsonNode originalProfiles = JsonSerialization.mapper.readTree(
                    original.getConfig().get(OID4VPAuthenticatorFactory.PROFILES_CONFIG));
            JsonNode profiles = JsonSerialization.mapper.readTree(
                    updated.getConfig().get(OID4VPAuthenticatorFactory.PROFILES_CONFIG));
            assertEquals(profileById(originalProfiles, "default"), profileById(profiles, "default"));
            ObjectNode updatedStbProfile = profileById(profiles, "stb-issuance").deepCopy();
            assertNotNull(updatedStbProfile.remove(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
            assertEquals(profileById(originalProfiles, "stb-issuance"), updatedStbProfile);
            assertEquals(
                    jwt,
                    profileById(profiles, "stb-issuance")
                            .path(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG)
                            .asText());
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void createsIssuanceRegistrationCertificateAndStoresItInIssuerInfo() throws Exception {
        String originalIssuerInfo = issuerInfoAttribute();
        try {
            setIssuerInfoAttribute("[{\"format\":\"metadata\",\"data\":\"existing-value\"},"
                    + "{\"format\":\"registration_cert\",\"data\":\"old-registration-certificate\"}]");
            String token = "registration-issuance-create-" + UUID.randomUUID();
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            token,
                            RegistrationKind.ISSUANCE,
                            "issuer",
                            "Issuance Registration Certificate",
                            List.of(new HubCredential(VCFormat.SD_JWT_VC, "urn:eudi:pid:de:1", null))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "created-registration-certificate", actual.expirationDate());
            assertEquals("Issuance Registration Certificate", actual.name());
            assertEquals("sandbox", actual.environment());
            assertNull(actual.credentialRequestId());
            assertNull(actual.reusedCredentialRequest());
            assertEquals(List.of("created-credential-issuance-1"), actual.credentialIssuanceIds());
            assertFalse(actual.reusedCertificate());

            JsonNode issuerInfo = JsonSerialization.mapper.readTree(issuerInfoAttribute());
            assertEquals(2, issuerInfo.size());
            assertEquals("metadata", issuerInfo.get(0).path("format").asText());
            assertEquals("existing-value", issuerInfo.get(0).path("data").asText());
            assertEquals(
                    OpenId4VpConstants.REGISTRATION_CERT_FORMAT,
                    issuerInfo.get(1).path("format").asText());
            assertEquals(jwt, issuerInfo.get(1).path("data").asText());
            assertFalse(issuerInfo.toString().contains("old-registration-certificate"));
        } finally {
            restoreIssuerInfoAttribute(originalIssuerInfo);
        }
    }

    @Test
    void reusesExistingCredentialIssuanceAndRegistrationCertificate() throws Exception {
        String originalIssuerInfo = issuerInfoAttribute();
        try {
            String token = StubEudiHubClientProvider.REGISTRATION_ISSUANCE_REUSE_TOKEN_PREFIX + UUID.randomUUID();
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            token,
                            RegistrationKind.ISSUANCE,
                            "issuer",
                            "Requested Issuance Name That Should Be Ignored",
                            List.of(new HubCredential(VCFormat.SD_JWT_VC, "urn:eudi:pid:de:1", null))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "existing-issuance-registration-certificate", actual.expirationDate());
            assertEquals("Existing Stub Issuance Certificate", actual.name());
            assertEquals("sandbox", actual.environment());
            assertNull(actual.credentialRequestId());
            assertNull(actual.reusedCredentialRequest());
            assertEquals(List.of("existing-credential-issuance"), actual.credentialIssuanceIds());
            assertTrue(actual.reusedCertificate());

            JsonNode issuerInfo = JsonSerialization.mapper.readTree(issuerInfoAttribute());
            assertEquals(1, issuerInfo.size());
            assertEquals(
                    OpenId4VpConstants.REGISTRATION_CERT_FORMAT,
                    issuerInfo.get(0).path("format").asText());
            assertEquals(jwt, issuerInfo.get(0).path("data").asText());
        } finally {
            restoreIssuerInfoAttribute(originalIssuerInfo);
        }
    }

    @ParameterizedTest
    @CsvSource({
        StubEudiHubClientProvider.REGISTRATION_REVOKED_TOKEN_PREFIX + ", revoked",
        StubEudiHubClientProvider.REGISTRATION_EXPIRED_TOKEN_PREFIX + ", expired"
    })
    void requestsANewRegistrationCertificateWhenTheExistingOneIsNotValid(String tokenPrefix, String status)
            throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            String token = tokenPrefix + UUID.randomUUID();
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            token,
                            RegistrationKind.PRESENTATION,
                            "global",
                            "New Registration Certificate",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            JsonNode payload = registrationCertificatePayload(jwt);
            assertEquals(
                    "created-registration-certificate",
                    payload.path("jti").asText(),
                    "Expected a new certificate for " + status);
            assertEquals(Instant.ofEpochSecond(payload.path("exp").asLong()).toString(), actual.expirationDate());
            assertEquals("New Registration Certificate", actual.name());
            assertEquals("created-credential-request", actual.credentialRequestId());
            assertFalse(actual.reusedCredentialRequest());
            assertFalse(actual.reusedCertificate());
            assertEquals(
                    jwt,
                    authenticatorConfig().getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void rejectsRegistrationCertificateRequestsWithoutManageRealmPermission() throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        UnprivilegedAdmin user = createUnprivilegedAdmin();
        try {
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            "registration-forbidden-" + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Forbidden Registration",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))),
                    userToken(user));

            assertEquals(HttpStatus.SC_FORBIDDEN, result.status());
            assertEquals(originalConfig, authenticatorConfig().getConfig());
        } finally {
            deleteUnprivilegedAdmin(user);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidRegistrationRequests")
    void rejectsInvalidRegistrationCertificateRequests(
            String scenario, RegistrationCertificateRequest request, String expectedDescription) throws Exception {
        Map<String, String> originalConfig = authenticatorConfigContents();
        HttpResult result = post("registration-certificate", request);

        OAuth2ErrorRepresentation error = result.error();
        assertEquals(HttpStatus.SC_BAD_REQUEST, result.status(), scenario);
        assertEquals(OAuthErrorException.INVALID_REQUEST, error.getError(), scenario);
        assertEquals(expectedDescription, error.getErrorDescription(), scenario);
        assertEquals(originalConfig, authenticatorConfig().getConfig(), scenario);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("registrationHubFailureScenarios")
    void propagatesRegistrationHubFailuresWithoutChangingTheRealmConfiguration(
            String scenario, String tokenPrefix, int expectedStatus, String expectedDescription) throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        Map<String, String> originalConfig = authenticatorConfigContents();
        try {
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            tokenPrefix + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Hub Failure",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));

            OAuth2ErrorRepresentation error = result.error();
            assertEquals(expectedStatus, result.status(), scenario);
            assertEquals(OAuthErrorException.SERVER_ERROR, error.getError(), scenario);
            assertEquals(expectedDescription, error.getErrorDescription(), scenario);
            assertEquals(originalConfig, authenticatorConfig().getConfig(), scenario);
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void listsIssuanceRegistrationTargetWhenRealmHasNoOpenId4VpFlow() throws Exception {
        HttpResult result = getToRealm(REALM_WITHOUT_OID4VP_FLOW, "registration-certificate/targets", adminToken());

        assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
        RegistrationTargetsResponse actual =
                JsonSerialization.mapper.treeToValue(result.body(), RegistrationTargetsResponse.class);
        assertTrue(actual.presentation().isEmpty());
        assertEquals(1, actual.issuance().size());
        RegistrationTarget issuance = actual.issuance().getFirst();
        assertEquals(RegistrationTarget.ISSUER_ID, issuance.id());
        assertEquals(RegistrationKind.ISSUANCE, issuance.kind());
        assertEquals(RegistrationTarget.ISSUER_LABEL, issuance.label());
    }

    @Test
    void createsGlobalPresentationRegistrationCertificateAndCreatesAuthenticatorConfigWhenMissing() throws Exception {
        List<AuthenticationExecutionInfoRepresentation> executions =
                realm(TEST_REALM_V2_NAME).flows().getExecutions(OID4VP_AUTH_FLOW);
        assertEquals(1, executions.size());
        AuthenticationExecutionInfoRepresentation execution = executions.getFirst();
        assertEquals(OID4VPAuthenticatorFactory.PROVIDER_ID, execution.getProviderId());
        assertNull(execution.getAuthenticationConfig());

        try {
            HttpResult result = postToRealm(
                    TEST_REALM_V2_NAME,
                    "registration-certificate",
                    registrationRequest(
                            "registration-configless-" + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Configless Registration Certificate",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub"))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "created-registration-certificate", actual.expirationDate());

            AuthenticationExecutionRepresentation updatedExecution =
                    realm(TEST_REALM_V2_NAME).flows().getExecution(execution.getId());
            assertNotNull(updatedExecution.getAuthenticatorConfig());
            AuthenticatorConfigRepresentation createdConfig =
                    realm(TEST_REALM_V2_NAME).flows().getAuthenticatorConfig(updatedExecution.getAuthenticatorConfig());
            assertEquals(
                    jwt, createdConfig.getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
        } finally {
            String configId = realm(TEST_REALM_V2_NAME)
                    .flows()
                    .getExecution(execution.getId())
                    .getAuthenticatorConfig();
            if (configId != null) {
                realm(TEST_REALM_V2_NAME).flows().removeAuthenticatorConfig(configId);
            }
        }
    }

    @Test
    void rejectsMalformedProfilesConfigurationWithClearErrorWithoutUpdatingConfig() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            AuthenticatorConfigRepresentation malformed = authenticatorConfig();
            Map<String, String> malformedConfig = new HashMap<>(malformed.getConfig());
            malformedConfig.put(OID4VPAuthenticatorFactory.PROFILES_CONFIG, "{not-json");
            malformed.setConfig(malformedConfig);
            updateAuthenticatorConfig(malformed);

            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            "registration-malformed-profiles-" + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Malformed Profiles",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));

            OAuth2ErrorRepresentation error = result.error();
            assertEquals(HttpStatus.SC_CONFLICT, result.status());
            assertEquals(OAuthErrorException.SERVER_ERROR, error.getError());
            assertEquals("The realm's OpenID4VP authentication profiles are invalid.", error.getErrorDescription());
            assertEquals(malformedConfig, authenticatorConfig().getConfig());
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void selectsNewestValidRegistrationCertificateForRepeatedTarget() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            StubEudiHubClientProvider.REGISTRATION_NEWEST_TOKEN_PREFIX + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Ignored Name",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "newer-registration-certificate", actual.expirationDate());
            assertEquals("Newer Registration Certificate", actual.name());
            assertEquals("existing-credential-request", actual.credentialRequestId());
            assertTrue(actual.reusedCredentialRequest());
            assertTrue(actual.reusedCertificate());
            assertEquals(
                    jwt,
                    authenticatorConfig().getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void ignoresValidRegistrationCertificateForDifferentCredentialRequest() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            StubEudiHubClientProvider.REGISTRATION_MISMATCHED_CERTIFICATE_TOKEN_PREFIX
                                    + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Requested Presentation Certificate",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "created-registration-certificate", actual.expirationDate());
            assertEquals("Requested Presentation Certificate", actual.name());
            assertEquals("created-credential-request", actual.credentialRequestId());
            assertFalse(actual.reusedCredentialRequest());
            assertFalse(actual.reusedCertificate());
            assertEquals(
                    jwt,
                    authenticatorConfig().getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void ignoresValidRegistrationCertificateForDifferentCredentialIssuances() throws Exception {
        String originalIssuerInfo = issuerInfoAttribute();
        try {
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            StubEudiHubClientProvider.REGISTRATION_ISSUANCE_MISMATCHED_CERTIFICATE_TOKEN_PREFIX
                                    + UUID.randomUUID(),
                            RegistrationKind.ISSUANCE,
                            "issuer",
                            "Requested Issuance Certificate",
                            List.of(new HubCredential(VCFormat.SD_JWT_VC, "urn:eudi:pid:de:1", null))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "created-registration-certificate", actual.expirationDate());
            assertEquals("Requested Issuance Certificate", actual.name());
            assertNull(actual.credentialRequestId());
            assertNull(actual.reusedCredentialRequest());
            assertEquals(List.of("created-credential-issuance-1"), actual.credentialIssuanceIds());
            assertFalse(actual.reusedCertificate());

            JsonNode issuerInfo = JsonSerialization.mapper.readTree(issuerInfoAttribute());
            assertEquals(1, issuerInfo.size());
            assertEquals(jwt, issuerInfo.get(0).path("data").asText());
        } finally {
            restoreIssuerInfoAttribute(originalIssuerInfo);
        }
    }

    @Test
    void doesNotReuseCredentialRequestWhoseClaimSetDiffers() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            StubEudiHubClientProvider.REGISTRATION_CLAIMS_MISMATCH_TOKEN_PREFIX + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Different Claims Certificate",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "created-registration-certificate", actual.expirationDate());
            assertEquals("created-credential-request", actual.credentialRequestId());
            assertFalse(actual.reusedCredentialRequest());
            assertFalse(actual.reusedCertificate());
            assertEquals(
                    jwt,
                    authenticatorConfig().getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void reusesExistingCredentialIssuanceAndCreatesMissingOneForIssuanceCertificate() throws Exception {
        String originalIssuerInfo = issuerInfoAttribute();
        try {
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            StubEudiHubClientProvider.REGISTRATION_ISSUANCE_PARTIAL_TOKEN_PREFIX + UUID.randomUUID(),
                            RegistrationKind.ISSUANCE,
                            "issuer",
                            "Partial Issuance Certificate",
                            List.of(
                                    new HubCredential(VCFormat.SD_JWT_VC, "urn:eudi:pid:de:1", null),
                                    new HubCredential(
                                            VCFormat.SD_JWT_VC,
                                            "https://credentials.example.com/identity_credential",
                                            null))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            assertRegistrationCertificate(jwt, "created-registration-certificate", actual.expirationDate());
            assertEquals("Partial Issuance Certificate", actual.name());
            assertNull(actual.credentialRequestId());
            assertNull(actual.reusedCredentialRequest());
            assertEquals(
                    List.of("existing-credential-issuance", "created-credential-issuance-1"),
                    actual.credentialIssuanceIds());
            assertFalse(actual.reusedCertificate());

            JsonNode issuerInfo = JsonSerialization.mapper.readTree(issuerInfoAttribute());
            assertEquals(1, issuerInfo.size());
            assertEquals(jwt, issuerInfo.get(0).path("data").asText());
        } finally {
            restoreIssuerInfoAttribute(originalIssuerInfo);
        }
    }

    @ParameterizedTest
    @CsvSource({
        StubEudiHubClientProvider.REGISTRATION_ISSUANCE_REVOKED_TOKEN_PREFIX + ", revoked",
        StubEudiHubClientProvider.REGISTRATION_ISSUANCE_EXPIRED_TOKEN_PREFIX + ", expired"
    })
    void requestsANewIssuanceRegistrationCertificateWhenExistingOneIsNotValid(String tokenPrefix, String status)
            throws Exception {
        String originalIssuerInfo = issuerInfoAttribute();
        try {
            HttpResult result = post(
                    "registration-certificate",
                    registrationRequest(
                            tokenPrefix + UUID.randomUUID(),
                            RegistrationKind.ISSUANCE,
                            "issuer",
                            "New Issuance Registration Certificate",
                            List.of(new HubCredential(VCFormat.SD_JWT_VC, "urn:eudi:pid:de:1", null))));

            assertEquals(HttpStatus.SC_OK, result.status(), result.body().toString());
            RegistrationCertificateResult actual =
                    JsonSerialization.mapper.treeToValue(result.body(), RegistrationCertificateResult.class);
            String jwt = actual.registrationCertificate();
            JsonNode payload = registrationCertificatePayload(jwt);
            assertEquals(
                    "created-registration-certificate",
                    payload.path("jti").asText(),
                    "Expected a new issuance certificate for " + status);
            assertEquals(Instant.ofEpochSecond(payload.path("exp").asLong()).toString(), actual.expirationDate());
            assertEquals("New Issuance Registration Certificate", actual.name());
            assertEquals(List.of("existing-credential-issuance"), actual.credentialIssuanceIds());
            assertFalse(actual.reusedCertificate());

            JsonNode issuerInfo = JsonSerialization.mapper.readTree(issuerInfoAttribute());
            assertEquals(1, issuerInfo.size());
            assertEquals(jwt, issuerInfo.get(0).path("data").asText());
        } finally {
            restoreIssuerInfoAttribute(originalIssuerInfo);
        }
    }

    @Test
    void repeatedPresentationRegistrationRequestReusesCreatedRequestAndCertificate() throws Exception {
        AuthenticatorConfigRepresentation original = authenticatorConfig();
        try {
            String token = StubEudiHubClientProvider.REGISTRATION_IDEMPOTENT_TOKEN_PREFIX + UUID.randomUUID();
            List<HubCredential> credentials = List.of(
                    presentationCredential("https://credentials.example.com/identity_credential", "sub", "username"));

            HttpResult first = post(
                    "registration-certificate",
                    registrationRequest(
                            token,
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Idempotent Registration Certificate",
                            credentials));
            assertEquals(HttpStatus.SC_OK, first.status(), first.body().toString());
            RegistrationCertificateResult firstResult =
                    JsonSerialization.mapper.treeToValue(first.body(), RegistrationCertificateResult.class);
            assertRegistrationCertificate(
                    firstResult.registrationCertificate(),
                    "created-registration-certificate",
                    firstResult.expirationDate());
            assertFalse(firstResult.reusedCredentialRequest());
            assertFalse(firstResult.reusedCertificate());

            HttpResult second = post(
                    "registration-certificate",
                    registrationRequest(
                            token, RegistrationKind.PRESENTATION, "global", "Ignored Second Name", credentials));
            assertEquals(HttpStatus.SC_OK, second.status(), second.body().toString());
            RegistrationCertificateResult secondResult =
                    JsonSerialization.mapper.treeToValue(second.body(), RegistrationCertificateResult.class);
            String secondJwt = secondResult.registrationCertificate();
            assertRegistrationCertificate(secondJwt, "created-registration-certificate", secondResult.expirationDate());
            assertEquals("Idempotent Registration Certificate", secondResult.name());
            assertEquals("created-credential-request", secondResult.credentialRequestId());
            assertTrue(secondResult.reusedCredentialRequest());
            assertTrue(secondResult.reusedCertificate());
            assertEquals(
                    secondJwt,
                    authenticatorConfig().getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));
        } finally {
            updateAuthenticatorConfig(original);
        }
    }

    @Test
    void repeatedIssuanceRegistrationRequestReusesCreatedIssuanceAndCertificate() throws Exception {
        String originalIssuerInfo = issuerInfoAttribute();
        try {
            String token = StubEudiHubClientProvider.REGISTRATION_ISSUANCE_IDEMPOTENT_TOKEN_PREFIX + UUID.randomUUID();
            List<HubCredential> credentials = List.of(new HubCredential(VCFormat.SD_JWT_VC, "urn:eudi:pid:de:1", null));

            HttpResult first = post(
                    "registration-certificate",
                    registrationRequest(
                            token,
                            RegistrationKind.ISSUANCE,
                            "issuer",
                            "Idempotent Issuance Certificate",
                            credentials));
            assertEquals(HttpStatus.SC_OK, first.status(), first.body().toString());
            RegistrationCertificateResult firstResult =
                    JsonSerialization.mapper.treeToValue(first.body(), RegistrationCertificateResult.class);
            assertRegistrationCertificate(
                    firstResult.registrationCertificate(),
                    "created-registration-certificate",
                    firstResult.expirationDate());
            assertEquals(List.of("created-credential-issuance-1"), firstResult.credentialIssuanceIds());
            assertFalse(firstResult.reusedCertificate());

            HttpResult second = post(
                    "registration-certificate",
                    registrationRequest(
                            token, RegistrationKind.ISSUANCE, "issuer", "Ignored Second Issuance Name", credentials));
            assertEquals(HttpStatus.SC_OK, second.status(), second.body().toString());
            RegistrationCertificateResult secondResult =
                    JsonSerialization.mapper.treeToValue(second.body(), RegistrationCertificateResult.class);
            String secondJwt = secondResult.registrationCertificate();
            assertRegistrationCertificate(secondJwt, "created-registration-certificate", secondResult.expirationDate());
            assertEquals("Idempotent Issuance Certificate", secondResult.name());
            assertEquals(List.of("created-credential-issuance-1"), secondResult.credentialIssuanceIds());
            assertTrue(secondResult.reusedCertificate());

            JsonNode issuerInfo = JsonSerialization.mapper.readTree(issuerInfoAttribute());
            assertEquals(1, issuerInfo.size());
            assertEquals(secondJwt, issuerInfo.get(0).path("data").asText());
        } finally {
            restoreIssuerInfoAttribute(originalIssuerInfo);
        }
    }

    @Test
    void requestingARegistrationCertificateOnlyUpdatesTheSelectedRealm() throws Exception {
        RealmResource otherRealm = realm(TEST_REALM_V2_NAME);
        Map<String, String> otherAttributesBefore = realmAttributes(otherRealm);
        List<String> otherFlowBefore = authorizationFlowSnapshot(otherRealm);
        Map<String, Map<String, String>> otherConfigsBefore = authorizationConfigSnapshot(otherRealm);

        AuthenticatorConfigRepresentation original = authenticatorConfig();
        String originalIssuerInfo = issuerInfoAttribute();
        try {
            HttpResult presentation = post(
                    "registration-certificate",
                    registrationRequest(
                            "registration-realm-scope-" + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "Realm Scoped Presentation Certificate",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))));
            assertEquals(
                    HttpStatus.SC_OK, presentation.status(), presentation.body().toString());
            RegistrationCertificateResult presentationResult =
                    JsonSerialization.mapper.treeToValue(presentation.body(), RegistrationCertificateResult.class);
            assertEquals(
                    presentationResult.registrationCertificate(),
                    authenticatorConfig().getConfig().get(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG));

            HttpResult issuance = post(
                    "registration-certificate",
                    registrationRequest(
                            "registration-realm-scope-issuance-" + UUID.randomUUID(),
                            RegistrationKind.ISSUANCE,
                            "issuer",
                            "Realm Scoped Issuance Certificate",
                            List.of(new HubCredential(VCFormat.SD_JWT_VC, "urn:eudi:pid:de:1", null))));
            assertEquals(HttpStatus.SC_OK, issuance.status(), issuance.body().toString());
            RegistrationCertificateResult issuanceResult =
                    JsonSerialization.mapper.treeToValue(issuance.body(), RegistrationCertificateResult.class);
            JsonNode issuerInfo = JsonSerialization.mapper.readTree(issuerInfoAttribute());
            assertEquals(
                    issuanceResult.registrationCertificate(),
                    issuerInfo.get(0).path("data").asText());

            assertEquals(otherAttributesBefore, realmAttributes(otherRealm));
            assertEquals(otherFlowBefore, authorizationFlowSnapshot(otherRealm));
            assertEquals(otherConfigsBefore, authorizationConfigSnapshot(otherRealm));
        } finally {
            updateAuthenticatorConfig(original);
            restoreIssuerInfoAttribute(originalIssuerInfo);
        }
    }

    @Test
    void viewRealmAdminCanListRegistrationTargetsButCannotRequestCertificate() throws Exception {
        UnprivilegedAdmin user = createAdminWithTargetRealmRole("view-realm");
        Map<String, String> originalConfig = authenticatorConfigContents();
        try {
            HttpResult targets = getToRealm(TEST_REALM_NAME, "registration-certificate/targets", userToken(user));
            assertEquals(HttpStatus.SC_OK, targets.status(), targets.body().toString());
            RegistrationTargetsResponse response =
                    JsonSerialization.mapper.treeToValue(targets.body(), RegistrationTargetsResponse.class);
            assertFalse(response.presentation().isEmpty());
            assertFalse(response.issuance().isEmpty());

            HttpResult request = post(
                    "registration-certificate",
                    registrationRequest(
                            "registration-view-realm-" + UUID.randomUUID(),
                            RegistrationKind.PRESENTATION,
                            "global",
                            "View Realm Request",
                            List.of(presentationCredential(
                                    "https://credentials.example.com/identity_credential", "sub", "username"))),
                    userToken(user));
            assertEquals(HttpStatus.SC_FORBIDDEN, request.status());
            assertEquals(originalConfig, authenticatorConfig().getConfig());
        } finally {
            deleteUnprivilegedAdmin(user);
        }
    }

    @Test
    void rejectsRegistrationTargetListingWithoutViewRealmPermission() throws Exception {
        UnprivilegedAdmin user = createUnprivilegedAdmin();
        try {
            HttpResult result = getToRealm(TEST_REALM_NAME, "registration-certificate/targets", userToken(user));
            assertEquals(HttpStatus.SC_FORBIDDEN, result.status());
        } finally {
            deleteUnprivilegedAdmin(user);
        }
    }

    private static Stream<Arguments> invalidRegistrationRequests() {
        List<HubCredential> credentials =
                List.of(presentationCredential("https://credentials.example.com/identity_credential", "sub"));
        return Stream.of(
                Arguments.of(
                        "missing credentials",
                        registrationRequest(
                                "registration-invalid-credentials",
                                RegistrationKind.PRESENTATION,
                                "global",
                                "Invalid",
                                List.of()),
                        "At least one credential is required for a registration certificate."),
                Arguments.of(
                        "invalid environment",
                        registrationRequest(
                                "registration-invalid-environment",
                                "stub-organization",
                                "staging",
                                RegistrationKind.PRESENTATION,
                                "global",
                                "Invalid",
                                credentials),
                        "The environment must be either 'sandbox' or 'live'."),
                Arguments.of(
                        "missing target",
                        registrationRequest(
                                "registration-invalid-target",
                                RegistrationKind.PRESENTATION,
                                "",
                                "Invalid",
                                credentials),
                        "The target ID is required."),
                Arguments.of(
                        "unknown profile target",
                        registrationRequest(
                                "registration-invalid-profile",
                                RegistrationKind.PRESENTATION,
                                "missing-profile",
                                "Invalid",
                                credentials),
                        "The selected OpenID4VP authentication profile no longer exists."));
    }

    private static Stream<Arguments> registrationHubFailureScenarios() {
        return Stream.of(
                Arguments.of(
                        "upstream failure",
                        StubEudiHubClientProvider.REGISTRATION_UPSTREAM_FAILURE_TOKEN_PREFIX,
                        HttpStatus.SC_SERVICE_UNAVAILABLE,
                        "Stub Hub unavailable"),
                Arguments.of(
                        "malformed certificate download",
                        StubEudiHubClientProvider.REGISTRATION_MALFORMED_CERTIFICATE_TOKEN_PREFIX,
                        HttpStatus.SC_BAD_GATEWAY,
                        "The EUDI Hub returned an invalid registration certificate."),
                Arguments.of(
                        "download failure",
                        StubEudiHubClientProvider.REGISTRATION_DOWNLOAD_FAILURE_TOKEN_PREFIX,
                        HttpStatus.SC_INTERNAL_SERVER_ERROR,
                        "Stub Hub download failed"),
                Arguments.of(
                        "empty certificate download",
                        StubEudiHubClientProvider.REGISTRATION_EMPTY_DOWNLOAD_TOKEN_PREFIX,
                        HttpStatus.SC_BAD_GATEWAY,
                        "The EUDI Hub returned an empty certificate response."),
                Arguments.of(
                        "malformed existing certificate download",
                        StubEudiHubClientProvider.REGISTRATION_MALFORMED_EXISTING_CERTIFICATE_TOKEN_PREFIX,
                        HttpStatus.SC_BAD_GATEWAY,
                        "The EUDI Hub returned an invalid registration certificate."),
                Arguments.of(
                        "oversized certificate download",
                        StubEudiHubClientProvider.REGISTRATION_OVERSIZED_DOWNLOAD_TOKEN_PREFIX,
                        HttpStatus.SC_BAD_GATEWAY,
                        "The EUDI Hub returned a certificate response that is too large."));
    }

    private HttpResult post(String operation, Object body) throws IOException {
        return post(operation, body, adminToken());
    }

    private HttpResult get(String operation) throws IOException {
        return getToRealm(TEST_REALM_NAME, operation, adminToken());
    }

    private HttpResult getToRealm(String realmName, String operation, String accessToken) throws IOException {
        HttpGet request = new HttpGet(adminEndpoint(realmName, operation));
        request.setHeader(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken);
        request.setHeader(HttpHeaders.ACCEPT, ContentType.APPLICATION_JSON.getMimeType());

        try (var response = httpClient.execute(request)) {
            String payload = EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
            return new HttpResult(response.getStatusLine().getStatusCode(), JsonSerialization.mapper.readTree(payload));
        }
    }

    private HttpResult post(String operation, Object body, String accessToken) throws IOException {
        return postToRealm(TEST_REALM_NAME, operation, body, accessToken);
    }

    private HttpResult postToRealm(String realmName, String operation, Object body) throws IOException {
        return postToRealm(realmName, operation, body, adminToken());
    }

    private HttpResult postToRealm(String realmName, String operation, Object body, String accessToken)
            throws IOException {
        HttpPost request = new HttpPost(adminEndpoint(realmName, operation));
        request.setHeader(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken);
        request.setHeader(HttpHeaders.ACCEPT, ContentType.APPLICATION_JSON.getMimeType());
        request.setEntity(
                new StringEntity(JsonSerialization.mapper.writeValueAsString(body), ContentType.APPLICATION_JSON));

        try (var response = httpClient.execute(request)) {
            String payload = EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
            return new HttpResult(response.getStatusLine().getStatusCode(), JsonSerialization.mapper.readTree(payload));
        }
    }

    private String adminEndpoint(String realmName, String operation) {
        return KeycloakUriBuilder.fromUri(keycloak.getAuthServerUrl())
                .path("admin/realms/{realm}/eudi-hub/" + operation)
                .build(realmName)
                .toString();
    }

    private static String adminToken() {
        return keycloak.getKeycloakAdminClient().tokenManager().getAccessTokenString();
    }

    private RealmResource realm() {
        return realm(TEST_REALM_NAME);
    }

    private RealmResource realm(String realmName) {
        return keycloak.getKeycloakAdminClient().realm(realmName);
    }

    private AuthenticatorConfigRepresentation authenticatorConfig() {
        return realm().flows().getAuthenticatorConfig(AUTH_CONFIG_ID);
    }

    private Map<String, String> authenticatorConfigContents() {
        return new HashMap<>(authenticatorConfig().getConfig());
    }

    private UnprivilegedAdmin createUnprivilegedAdmin() {
        String username = "eudi-hub-unprivileged-" + UUID.randomUUID();
        String password = UUID.randomUUID().toString();
        UserRepresentation user = new UserRepresentation();
        user.setUsername(username);
        user.setEnabled(true);

        var users = keycloak.getKeycloakAdminClient().realm("master").users();
        String userId;
        try (var response = users.create(user)) {
            assertEquals(HttpStatus.SC_CREATED, response.getStatus());
            String path = response.getLocation().getPath();
            userId = path.substring(path.lastIndexOf('/') + 1);
        }

        CredentialRepresentation credential = new CredentialRepresentation();
        credential.setType(CredentialRepresentation.PASSWORD);
        credential.setValue(password);
        credential.setTemporary(false);
        users.get(userId).resetPassword(credential);
        return new UnprivilegedAdmin(userId, username, password);
    }

    private String userToken(UnprivilegedAdmin user) throws IOException {
        List<BasicNameValuePair> params = List.of(
                new BasicNameValuePair(OAuth2Constants.GRANT_TYPE, OAuth2Constants.PASSWORD),
                new BasicNameValuePair(OAuth2Constants.CLIENT_ID, "admin-cli"),
                new BasicNameValuePair(OAuth2Constants.USERNAME, user.username()),
                new BasicNameValuePair(OAuth2Constants.PASSWORD, user.password()));
        HttpPost request = new HttpPost(KeycloakUriBuilder.fromUri(keycloak.getAuthServerUrl())
                .path("realms/master/protocol/openid-connect/token")
                .build()
                .toString());
        request.setEntity(new UrlEncodedFormEntity(params));

        try (var response = httpClient.execute(request)) {
            assertEquals(HttpStatus.SC_OK, response.getStatusLine().getStatusCode());
            JsonNode tokenResponse = JsonSerialization.mapper.readTree(
                    EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8));
            return tokenResponse.path(OAuth2Constants.ACCESS_TOKEN).asText();
        }
    }

    private void deleteUnprivilegedAdmin(UnprivilegedAdmin user) {
        try (var response =
                keycloak.getKeycloakAdminClient().realm("master").users().delete(user.id())) {
            assertEquals(HttpStatus.SC_NO_CONTENT, response.getStatus());
        }
    }

    private static Map<String, String> realmAttributes(RealmResource realm) {
        RealmRepresentation representation = realm.toRepresentation();
        return new HashMap<>(representation.getAttributes() == null ? Map.of() : representation.getAttributes());
    }

    private static List<String> authorizationFlowSnapshot(RealmResource realm) {
        return realm.flows().getExecutions(OID4VP_AUTH_FLOW).stream()
                .map(execution -> execution.getId()
                        + ":"
                        + execution.getProviderId()
                        + ":"
                        + execution.getAuthenticationConfig()
                        + ":"
                        + execution.getRequirement())
                .toList();
    }

    private static Map<String, Map<String, String>> authorizationConfigSnapshot(RealmResource realm) {
        Map<String, Map<String, String>> snapshot = new HashMap<>();
        for (AuthenticationExecutionInfoRepresentation execution : realm.flows().getExecutions(OID4VP_AUTH_FLOW)) {
            String configId = execution.getAuthenticationConfig();
            if (configId != null) {
                snapshot.put(
                        configId,
                        new HashMap<>(
                                realm.flows().getAuthenticatorConfig(configId).getConfig()));
            }
        }
        return snapshot;
    }

    private UnprivilegedAdmin createAdminWithTargetRealmRole(String roleName) {
        UnprivilegedAdmin user = createUnprivilegedAdmin();
        RealmResource masterRealm = keycloak.getKeycloakAdminClient().realm("master");
        String targetAdminClientId = TEST_REALM_NAME + "-realm";
        String clientUuid = masterRealm
                .clients()
                .findByClientId(targetAdminClientId)
                .getFirst()
                .getId();
        RoleRepresentation role =
                masterRealm.clients().get(clientUuid).roles().get(roleName).toRepresentation();
        masterRealm.users().get(user.id()).roles().clientLevel(clientUuid).add(List.of(role));
        return user;
    }

    private String addConfiglessAuthenticatorExecution() {
        Set<String> existingExecutionIds = realm().flows().getExecutions(OID4VP_AUTH_FLOW).stream()
                .map(AuthenticationExecutionInfoRepresentation::getId)
                .collect(Collectors.toSet());
        realm().flows().addExecution(OID4VP_AUTH_FLOW, Map.of("provider", OID4VPAuthenticatorFactory.PROVIDER_ID));
        return realm().flows().getExecutions(OID4VP_AUTH_FLOW).stream()
                .map(AuthenticationExecutionInfoRepresentation::getId)
                .filter(id -> !existingExecutionIds.contains(id))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("The configless execution was not added to the flow"));
    }

    private void removeExecutionAndAuthenticatorConfig(String executionId) {
        String configId = realm().flows().getExecution(executionId).getAuthenticatorConfig();
        realm().flows().removeExecution(executionId);
        if (configId != null) {
            try {
                realm().flows().getAuthenticatorConfig(configId);
                realm().flows().removeAuthenticatorConfig(configId);
            } catch (NotFoundException ignored) {
                // Removing the execution may also remove its configuration.
            }
        }
    }

    private static Organization stubOrganization(String token) {
        OrganizationDetails details = StubEudiHubClientProvider.organizationDetails(token);
        OrganizationSummary summary = StubEudiHubClientProvider.organizationSummary(token);
        return new Organization(
                summary.id(),
                summary.name(),
                OrganizationDetailsMapper.environmentOptions(details),
                OrganizationDetailsMapper.supportUris(details),
                OrganizationDetailsMapper.identifiers(details),
                OrganizationDetailsMapper.serviceDescriptions(details),
                OrganizationDetailsMapper.privacyPolicyUris(details),
                OrganizationDetailsMapper.infoUris(details));
    }

    private static RegistrationCertificateRequest registrationRequest(
            String token, RegistrationKind type, String targetId, String name, List<HubCredential> credentials) {
        return registrationRequest(token, "stub-organization", "sandbox", type, targetId, name, credentials);
    }

    private static RegistrationCertificateRequest registrationRequest(
            String token,
            String organizationId,
            String environment,
            RegistrationKind type,
            String targetId,
            String name,
            List<HubCredential> credentials) {
        return new RegistrationCertificateRequest(
                token,
                organizationId,
                environment,
                type,
                targetId,
                name,
                "https://support.example.test",
                "https://info.example.test",
                "https://privacy.example.test",
                new Identifier("urn:example:id", "stub-organization"),
                List.of(new LocalizedText("en", "Stub service")),
                List.of(new LocalizedText("en", "Stub purpose")),
                credentials);
    }

    private static HubCredential presentationCredential(String type, String... claims) {
        return new HubCredential(
                VCFormat.SD_JWT_VC,
                type,
                Stream.of(claims)
                        .map(claim -> new HubCredential.Claim(List.of(claim)))
                        .toList());
    }

    private static JsonNode registrationCertificatePayload(String jwt) throws Exception {
        return new JWSInput(jwt).readJsonContent(JsonNode.class);
    }

    private static void assertRegistrationCertificate(String jwt, String expectedId, String expirationDate)
            throws Exception {
        JsonNode payload = registrationCertificatePayload(jwt);
        assertEquals(expectedId, payload.path("jti").asText());
        long expiration = payload.path("exp").asLong();
        long expectedExpiration =
                ZonedDateTime.now(ZoneOffset.UTC).plusYears(10).toEpochSecond();
        assertTrue(
                Math.abs(expiration - expectedExpiration) < 300,
                "Registration certificate expiration should be about 10 years from now, but was "
                        + Instant.ofEpochSecond(expiration));
        assertEquals(Instant.ofEpochSecond(expiration).toString(), expirationDate);
    }

    private static JsonNode profileById(JsonNode profiles, String profileId) {
        for (JsonNode profile : profiles) {
            if (profileId.equals(profile.path("id").asText())) {
                return profile;
            }
        }
        throw new AssertionError("Profile not found: " + profileId);
    }

    private void createCredentialScope(String name, String type, String format) {
        ClientScopeRepresentation scope = new ClientScopeRepresentation();
        scope.setName(name);
        scope.setProtocol(OID4VCIConstants.OID4VC_PROTOCOL);
        scope.setAttributes(Map.of(
                CredentialScopeModel.VC_CONFIGURATION_ID, name,
                CredentialScopeModel.VCT, type,
                CredentialScopeModel.VC_FORMAT, format));
        try (var response = realm().clientScopes().create(scope)) {
            assertEquals(HttpStatus.SC_CREATED, response.getStatus());
        }
    }

    private void removeCredentialScopes(List<String> names) {
        for (String name : names) {
            realm().clientScopes().findAll().stream()
                    .filter(scope -> name.equals(scope.getName()))
                    .map(ClientScopeRepresentation::getId)
                    .findFirst()
                    .ifPresent(scopeId -> realm().clientScopes().get(scopeId).remove());
        }
    }

    private String issuerInfoAttribute() {
        RealmRepresentation representation = realm().toRepresentation();
        return representation.getAttributes() == null
                ? null
                : representation.getAttributes().get(OID4VCIssuerWellKnownProvider.ISSUER_INFO_ATTR);
    }

    private void setIssuerInfoAttribute(String value) {
        updateRealmAttribute(OID4VCIssuerWellKnownProvider.ISSUER_INFO_ATTR, value);
    }

    private void restoreIssuerInfoAttribute(String original) {
        updateRealmAttribute(OID4VCIssuerWellKnownProvider.ISSUER_INFO_ATTR, original);
    }

    private void updateRealmAttribute(String name, String value) {
        RealmRepresentation representation = realm().toRepresentation();
        Map<String, String> attributes =
                new HashMap<>(representation.getAttributes() == null ? Map.of() : representation.getAttributes());
        if (value == null) {
            attributes.remove(name);
        } else {
            attributes.put(name, value);
        }
        representation.setAttributes(attributes);
        realm().update(representation);
    }

    private static Map<String, String> certificateRequest(String token, String name) {
        return Map.of(
                "token", token,
                "organizationId", "stub-organization",
                "environment", "sandbox",
                "supportUri", "https://support.example.test",
                "name", name);
    }

    private record UnprivilegedAdmin(String id, String username, String password) {}

    private void updateAuthenticatorConfig(AuthenticatorConfigRepresentation config) {
        realm().flows().updateAuthenticatorConfig(config.getId(), config);
    }

    private record HttpResult(int status, JsonNode body) {
        OAuth2ErrorRepresentation error() throws IOException {
            return JsonSerialization.mapper.treeToValue(body, OAuth2ErrorRepresentation.class);
        }
    }
}
