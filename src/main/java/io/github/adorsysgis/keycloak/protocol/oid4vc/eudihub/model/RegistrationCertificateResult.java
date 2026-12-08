package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

/** The registration certificate returned to the admin UI. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record RegistrationCertificateResult(
        String registrationCertificate,
        String name,
        String environment,
        String expirationDate,
        String credentialRequestId,
        Boolean reusedCredentialRequest,
        List<String> credentialIssuanceIds,
        Boolean reusedCertificate) {}
