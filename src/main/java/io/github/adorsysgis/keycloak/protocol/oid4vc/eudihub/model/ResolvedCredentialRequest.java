package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.CredentialRequest;

/** A credential request found at or created in the EUDI Hub. */
public record ResolvedCredentialRequest(CredentialRequest request, boolean reused) {}
