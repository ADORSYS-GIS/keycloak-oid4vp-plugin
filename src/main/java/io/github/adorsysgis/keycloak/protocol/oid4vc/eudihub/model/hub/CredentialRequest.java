package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.HubCredential;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.LocalizedText;
import java.util.List;

/** Credential request (intended use) as tracked by the EUDI Hub. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record CredentialRequest(
        String id,
        String name,
        List<LocalizedText> purpose,
        List<HubCredential> credentials,
        String privacyPolicy,
        List<String> environments) {}
