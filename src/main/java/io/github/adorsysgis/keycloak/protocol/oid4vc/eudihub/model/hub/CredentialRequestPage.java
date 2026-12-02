package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;

/** Page of credential requests. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record CredentialRequestPage(List<CredentialRequest> items) {}
