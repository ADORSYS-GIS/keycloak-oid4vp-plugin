package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.RegistrationCertificate;

/** A registration certificate downloaded from the EUDI Hub. */
public record IssuedRegistrationCertificate(String jwt, RegistrationCertificate certificate, boolean reused) {}
