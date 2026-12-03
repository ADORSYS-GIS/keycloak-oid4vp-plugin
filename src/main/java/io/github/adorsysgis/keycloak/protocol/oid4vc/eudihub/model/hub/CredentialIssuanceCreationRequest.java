package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import java.util.List;

/** Request body of {@code POST /v1/organizations/{id}/credential-issuances}. */
public record CredentialIssuanceCreationRequest(String name, HubCredential credential, List<String> environments) {}
