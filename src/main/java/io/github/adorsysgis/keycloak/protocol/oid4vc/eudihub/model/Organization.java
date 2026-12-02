package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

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
        List<String> infoUris) {

    /** Keeps the access-certificate response shape usable without the registration details. */
    public Organization(String id, String name, List<Environment> environments, List<String> supportUris) {
        this(id, name, environments, supportUris, List.of(), List.of(), List.of(), List.of());
    }
}
