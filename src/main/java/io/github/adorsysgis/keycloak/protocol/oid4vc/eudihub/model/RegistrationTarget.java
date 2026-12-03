package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.HubCredential;
import java.util.List;

/** A configurable registration-certificate target detected from the realm. */
public record RegistrationTarget(
        String id,
        String kind,
        String label,
        List<HubCredential> credentials,
        String registrationCertificate,
        String expirationDate) {}
