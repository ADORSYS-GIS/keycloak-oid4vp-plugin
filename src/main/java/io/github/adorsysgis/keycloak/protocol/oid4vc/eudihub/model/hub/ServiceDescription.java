package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;

/** A named, localized service description of an organization. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ServiceDescription(String name, List<LocalizedText> descriptions) {}
