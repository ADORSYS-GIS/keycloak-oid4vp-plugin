package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.Identifier;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.ServiceDescription;
import java.util.List;

/** An organization with the certificate options loaded from its EUDI Hub details. */
public record Organization(
        String id,
        String name,
        List<Environment> environments,
        List<String> supportUris,
        List<Identifier> identifiers,
        List<ServiceDescription> serviceDescriptions,
        List<String> privacyPolicyUris,
        List<String> infoUris) {}
