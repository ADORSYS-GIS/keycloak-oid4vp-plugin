package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Identifier;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.LocalizedText;
import java.util.List;

/** Request body of {@code POST /v1/organizations/{id}/registration-certificates}. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record RegistrationCertificateCreationRequest(
        String name,
        String environment,
        Identifier identifier,
        List<LocalizedText> serviceDescription,
        String supportUri,
        String infoUri,
        String type,
        String credentialRequestId,
        List<String> credentialIssuanceIds) {}
