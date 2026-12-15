package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

/** A credential type and the claims a credential request declares for it. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record HubCredential(String format, String type, List<Claim> claims) {

    /** One claim path as the EUDI Hub models it. */
    public record Claim(List<String> path) {}
}
