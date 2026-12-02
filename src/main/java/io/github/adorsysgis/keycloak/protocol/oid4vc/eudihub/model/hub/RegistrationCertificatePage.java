package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;

/** Page of registration certificates. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record RegistrationCertificatePage(List<RegistrationCertificate> items) {}
