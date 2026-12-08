package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonInclude;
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
        RegistrationCertificateType type,
        String credentialRequestId,
        List<String> credentialIssuanceIds) {}
