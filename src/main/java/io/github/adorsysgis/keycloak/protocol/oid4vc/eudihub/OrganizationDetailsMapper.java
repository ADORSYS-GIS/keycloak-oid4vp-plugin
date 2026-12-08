package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.Environment;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.Identifier;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.OrganizationDetails;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.ServiceDescription;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import org.jboss.logging.Logger;
import org.keycloak.utils.StringUtil;

/** Maps EUDI Hub organization details to the options shown in the admin UI. */
final class OrganizationDetailsMapper {

    private static final Logger logger = Logger.getLogger(OrganizationDetailsMapper.class);

    private OrganizationDetailsMapper() {}

    static List<Identifier> identifiers(OrganizationDetails details) {
        if (details == null
                || details.legalInformation() == null
                || details.legalInformation().identifier() == null) {
            return List.of();
        }
        return details.legalInformation().identifier().stream()
                .filter(identifier -> identifier != null
                        && StringUtil.isNotBlank(identifier.type())
                        && StringUtil.isNotBlank(identifier.value()))
                .map(identifier -> new Identifier(
                        identifier.type().trim(), identifier.value().trim()))
                .toList();
    }

    static List<ServiceDescription> serviceDescriptions(OrganizationDetails details) {
        if (details == null || details.serviceDescription() == null) {
            return List.of();
        }
        return details.serviceDescription().stream()
                .filter(Objects::nonNull)
                .map(description -> new ServiceDescription(description.name(), description.descriptions()))
                .filter(description -> description.descriptions() != null
                        && !description.descriptions().isEmpty())
                .toList();
    }

    static List<String> privacyPolicyUris(OrganizationDetails details) {
        return details == null
                        || details.legalInformation() == null
                        || details.legalInformation().privacyPolicyUris() == null
                ? List.of()
                : distinctTexts(details.legalInformation().privacyPolicyUris());
    }

    static List<String> infoUris(OrganizationDetails details) {
        return details == null
                        || details.contactInformation() == null
                        || details.contactInformation().infoUris() == null
                ? List.of()
                : distinctTexts(details.contactInformation().infoUris());
    }

    /** Returns the distinct support URIs reported in the organization's Hub details. */
    static List<String> supportUris(OrganizationDetails details) {
        List<String> supportUris = details.contactInformation() == null
                ? null
                : details.contactInformation().supportUris();
        if (supportUris == null) {
            logger.debug("The EUDI Hub returned no contact information for an organization.");
            return List.of();
        }
        return supportUris.stream().filter(StringUtil::isNotBlank).distinct().toList();
    }

    /** Converts Hub environments to distinct options for the admin UI. */
    static List<Environment> environmentOptions(OrganizationDetails details) {
        if (details.environments() == null) {
            logger.debug("The EUDI Hub returned no environments for an organization.");
            return List.of();
        }
        return details.environments().stream()
                .filter(StringUtil::isNotBlank)
                .map(OrganizationDetailsMapper::parseEnvironment)
                .flatMap(Optional::stream)
                .distinct()
                .toList();
    }

    private static List<String> distinctTexts(List<String> values) {
        return values.stream()
                .filter(StringUtil::isNotBlank)
                .map(String::trim)
                .distinct()
                .toList();
    }

    /** Resolves an environment reported by the Hub, ignoring values this version does not support. */
    private static Optional<Environment> parseEnvironment(String value) {
        try {
            return Optional.of(Environment.valueOf(value.toUpperCase(Locale.ROOT)));
        } catch (IllegalArgumentException e) {
            logger.debugf("Ignoring the EUDI Hub environment '%s' that this version does not support.", value);
            return Optional.empty();
        }
    }
}
