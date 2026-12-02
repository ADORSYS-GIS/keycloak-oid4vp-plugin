package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import java.util.List;

/**
 * Request to obtain a registration certificate from the EUDI Hub and configure it for
 * presentation (an OpenID4VP authentication profile or the global default) or issuance.
 */
public record RegistrationCertificateRequest(
        String token,
        String organizationId,
        String environment,
        String type,
        String targetId,
        String name,
        String supportUri,
        String infoUri,
        String privacyPolicy,
        Identifier identifier,
        List<LocalizedText> serviceDescription,
        List<LocalizedText> purpose,
        List<HubCredential> credentials) {}
