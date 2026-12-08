package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.Identifier;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.LocalizedText;
import java.util.List;

/** The normalized details used to create a registration certificate at the EUDI Hub. */
public record RegistrationMetadata(
        String name,
        String supportUri,
        String infoUri,
        String privacyPolicy,
        Identifier identifier,
        List<LocalizedText> serviceDescription,
        List<LocalizedText> purpose) {}
