package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.HubCredential;
import java.util.List;

/** Credential type an issuer provides, as tracked by the EUDI Hub. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record CredentialIssuance(String id, String name, HubCredential credential, List<String> environments) {}
