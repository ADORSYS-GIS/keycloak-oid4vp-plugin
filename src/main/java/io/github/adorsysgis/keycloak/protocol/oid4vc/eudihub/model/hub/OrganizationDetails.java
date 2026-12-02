package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Identifier;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.ServiceDescription;
import java.util.List;

/** Response of {@code GET /v1/organizations/{id}}. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record OrganizationDetails(
        String id,
        String name,
        String tradeName,
        List<ServiceDescription> serviceDescription,
        LegalInformation legalInformation,
        ContactInformation contactInformation,
        List<String> environments) {

    /** Legal identity and privacy information of an organization. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record LegalInformation(List<Identifier> identifier, List<String> privacyPolicyUris) {}

    /** Contact channels of an organization. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ContactInformation(List<String> supportUris, List<String> infoUris) {}
}
