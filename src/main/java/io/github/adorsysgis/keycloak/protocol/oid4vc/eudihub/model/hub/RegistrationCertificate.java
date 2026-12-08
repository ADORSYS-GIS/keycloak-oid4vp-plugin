package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.time.Instant;
import java.util.List;

/**
 * Registration certificate as listed, created or revoked by the EUDI Hub.
 * Response of {@code /v1/organizations/{id}/registration-certificates}.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record RegistrationCertificate(
        String id,
        String name,
        CertificateStatus status,
        RegistrationCertificateType type,
        String environment,
        String createdAt,
        String validFromDate,
        Instant expirationDate,
        String credentialRequestId,
        List<String> credentialIssuanceIds) {}
