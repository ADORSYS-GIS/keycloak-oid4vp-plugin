package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.HubCredential;
import java.util.List;

/** A configurable registration-certificate target detected from the realm. */
public record RegistrationTarget(String id, RegistrationKind kind, String label, List<HubCredential> credentials) {

    public static final String GLOBAL_ID = "global";
    public static final String ISSUER_ID = "issuer";
    public static final String GLOBAL_LABEL = "Global default (all profiles)";
    public static final String ISSUER_LABEL = "Issuer metadata";
}
