package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** An official identifier of an organization at the EUDI Hub. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Identifier(String type, String value) {}
