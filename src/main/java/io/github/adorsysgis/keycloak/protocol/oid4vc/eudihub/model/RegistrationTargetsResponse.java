package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import java.util.List;

/** Registration-certificate targets for presentation and issuance. */
public record RegistrationTargetsResponse(List<RegistrationTarget> presentation, List<RegistrationTarget> issuance) {}
