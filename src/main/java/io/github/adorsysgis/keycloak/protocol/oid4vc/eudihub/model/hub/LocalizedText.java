package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** A localized text as the EUDI Hub models it. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record LocalizedText(String lang, String content) {}
