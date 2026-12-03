package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import java.util.List;

/** Request body of {@code POST /v1/organizations/{id}/credential-requests}. */
public record CredentialRequestCreationRequest(
        String name,
        List<LocalizedText> purpose,
        List<HubCredential> credentials,
        String privacyPolicy,
        List<String> environments) {}
