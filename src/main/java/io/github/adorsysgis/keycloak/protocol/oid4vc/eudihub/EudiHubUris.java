package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import java.net.URI;
import org.keycloak.common.util.KeycloakUriBuilder;

/** Builds the EUDI Hub API URIs used by {@link EudiHubService}. */
final class EudiHubUris {

    private static final int PAGE_LIMIT = 100;

    private final String baseUrl;

    EudiHubUris(String baseUrl) {
        this.baseUrl = baseUrl;
    }

    URI currentUserOrganizations() {
        return builder().path("/v1/me").build();
    }

    URI organization(String organizationId) {
        return organizationBuilder(organizationId).build();
    }

    URI accessCertificates(String organizationId) {
        return organizationBuilder(organizationId).path("/access-certificates").build();
    }

    URI accessCertificates(String organizationId, String environment) {
        return withEnvironment(organizationBuilder(organizationId).path("/access-certificates"), environment);
    }

    URI accessCertificateDownload(String organizationId, String certificateId) {
        return organizationBuilder(organizationId)
                .path("/access-certificates")
                .segment(certificateId)
                .path("/download")
                .build();
    }

    URI credentialRequests(String organizationId) {
        return organizationBuilder(organizationId).path("/credential-requests").build();
    }

    URI credentialRequests(String organizationId, String environment) {
        return withEnvironment(organizationBuilder(organizationId).path("/credential-requests"), environment);
    }

    URI credentialIssuances(String organizationId) {
        return organizationBuilder(organizationId).path("/credential-issuances").build();
    }

    URI credentialIssuances(String organizationId, String environment) {
        return withEnvironment(organizationBuilder(organizationId).path("/credential-issuances"), environment);
    }

    URI registrationCertificates(String organizationId) {
        return organizationBuilder(organizationId)
                .path("/registration-certificates")
                .build();
    }

    URI registrationCertificates(String organizationId, String environment) {
        return withEnvironment(organizationBuilder(organizationId).path("/registration-certificates"), environment);
    }

    URI registrationCertificateDownload(String organizationId, String certificateId) {
        return organizationBuilder(organizationId)
                .path("/registration-certificates")
                .segment(certificateId)
                .path("/download")
                .build();
    }

    private KeycloakUriBuilder organizationBuilder(String organizationId) {
        return builder().path("/v1/organizations").segment(organizationId);
    }

    private static URI withEnvironment(KeycloakUriBuilder builder, String environment) {
        return builder.queryParam("environment", environment)
                .queryParam("limit", PAGE_LIMIT)
                .build();
    }

    private KeycloakUriBuilder builder() {
        return KeycloakUriBuilder.fromUri(baseUrl);
    }
}
