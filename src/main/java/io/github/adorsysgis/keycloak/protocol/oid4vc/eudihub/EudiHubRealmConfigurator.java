package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.apache.http.HttpStatus.SC_CONFLICT;
import static org.apache.http.HttpStatus.SC_INTERNAL_SERVER_ERROR;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.RegistrationTarget;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.OID4VPUserAuthEndpointBase;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.authenticator.OID4VPAuthenticatorFactory;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.utils.OpenId4VpConstants;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jboss.logging.Logger;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oid4vc.issuance.OID4VCIssuerWellKnownProvider;
import org.keycloak.protocol.oid4vc.model.CredentialIssuer;
import org.keycloak.util.JsonSerialization;
import org.keycloak.utils.StringUtil;

/**
 * Reads and updates the realm configuration that stores the EUDI Hub certificates: the OpenID4VP
 * authenticator configuration and the {@code issuer_info} realm attribute.
 */
final class EudiHubRealmConfigurator {

    private static final Logger logger = Logger.getLogger(EudiHubRealmConfigurator.class);

    private final RealmModel realm;

    EudiHubRealmConfigurator(RealmModel realm) {
        this.realm = realm;
    }

    /** Resolves the single OpenID4VP authenticator in the realm's {@code oid4vp auth} flow. */
    AuthenticationExecutionModel authenticatorExecution() {
        AuthenticationFlowModel flow = realm.getFlowByAlias(OID4VPUserAuthEndpointBase.OID4VP_AUTH_FLOW);
        if (flow == null) {
            throw EudiHubErrors.exception(SC_CONFLICT, "The realm has no 'oid4vp auth' flow.");
        }

        List<AuthenticationExecutionModel> executions = realm.getAuthenticationExecutionsStream(flow.getId())
                .filter(execution -> OID4VPAuthenticatorFactory.PROVIDER_ID.equals(execution.getAuthenticator()))
                .toList();
        if (executions.size() != 1) {
            throw EudiHubErrors.exception(
                    SC_CONFLICT, "The 'oid4vp auth' flow must contain exactly one OpenID4VP authenticator.");
        }
        return executions.getFirst();
    }

    /** Returns the configuration attached to the execution, or {@code null} when there is none. */
    AuthenticatorConfigModel authenticatorConfig(AuthenticationExecutionModel execution) {
        return StringUtil.isBlank(execution.getAuthenticatorConfig())
                ? null
                : realm.getAuthenticatorConfigById(execution.getAuthenticatorConfig());
    }

    /** Stores the access certificate in the execution's authenticator configuration. */
    void configureAccessCertificate(AuthenticationExecutionModel execution, String certificate) {
        updateAuthenticatorConfig(execution, OID4VPAuthenticatorFactory.ACCESS_CERTIFICATE_CONFIG, certificate);
    }

    /** Stores the registration certificate globally or in the selected OpenID4VP profile. */
    void configureRegistrationCertificate(String targetId, String certificate) {
        AuthenticationExecutionModel execution = authenticatorExecution();
        if (StringUtil.isBlank(targetId) || RegistrationTarget.GLOBAL_ID.equals(targetId)) {
            updateAuthenticatorConfig(
                    execution, OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG, certificate);
            return;
        }

        AuthenticatorConfigModel config = authenticatorConfigForWrite(execution);
        Map<String, String> current = config.getConfig() == null ? Map.of() : config.getConfig();
        updateAuthenticatorConfig(
                config,
                OID4VPAuthenticatorFactory.PROFILES_CONFIG,
                updateProfileRegistrationCertificate(
                        current.get(OID4VPAuthenticatorFactory.PROFILES_CONFIG), targetId, certificate));
    }

    /** Stores the registration certificate in the realm's {@code issuer_info} attribute. */
    void configureIssuerInfo(String certificate) {
        List<CredentialIssuer.IssuerInfo> issuerInfo = Optional.ofNullable(
                        OID4VCIssuerWellKnownProvider.getIssuerInfo(realm))
                .orElseGet(List::of);

        List<CredentialIssuer.IssuerInfo> updated = new ArrayList<>();
        boolean replaced = false;
        for (CredentialIssuer.IssuerInfo entry : issuerInfo) {
            if (entry == null) {
                continue;
            }
            if (OpenId4VpConstants.REGISTRATION_CERT_FORMAT.equals(entry.getFormat())) {
                updated.add(new CredentialIssuer.IssuerInfo()
                        .setFormat(OpenId4VpConstants.REGISTRATION_CERT_FORMAT)
                        .setData(TextNode.valueOf(certificate)));
                replaced = true;
            } else {
                updated.add(entry);
            }
        }
        if (!replaced) {
            updated.add(new CredentialIssuer.IssuerInfo()
                    .setFormat(OpenId4VpConstants.REGISTRATION_CERT_FORMAT)
                    .setData(TextNode.valueOf(certificate)));
        }

        try {
            realm.setAttribute(
                    OID4VCIssuerWellKnownProvider.ISSUER_INFO_ATTR,
                    JsonSerialization.mapper.writeValueAsString(updated));
        } catch (IOException e) {
            logger.error("Could not update the realm's issuer_info attribute.", e);
            throw EudiHubErrors.exception(
                    SC_INTERNAL_SERVER_ERROR, "Could not configure the registration certificate.");
        }
    }

    private AuthenticatorConfigModel authenticatorConfigForWrite(AuthenticationExecutionModel execution) {
        AuthenticatorConfigModel config = authenticatorConfig(execution);
        if (config != null) {
            return config;
        }

        config = new AuthenticatorConfigModel();
        config.setAlias("OpenID4VP Authenticator Config (%s)".formatted(execution.getId()));
        config.setConfig(new LinkedHashMap<>());
        config = realm.addAuthenticatorConfig(config);

        execution.setAuthenticatorConfig(config.getId());
        realm.updateAuthenticatorExecution(execution);
        return config;
    }

    private void updateAuthenticatorConfig(AuthenticationExecutionModel execution, String key, String value) {
        updateAuthenticatorConfig(authenticatorConfigForWrite(execution), key, value);
    }

    private void updateAuthenticatorConfig(AuthenticatorConfigModel config, String key, String value) {
        Map<String, String> updated = new LinkedHashMap<>();
        if (config.getConfig() != null) {
            updated.putAll(config.getConfig());
        }
        updated.put(key, value);
        config.setConfig(updated);
        realm.updateAuthenticatorConfig(config);
    }

    private static String updateProfileRegistrationCertificate(
            String profilesJson, String profileId, String certificate) {
        if (StringUtil.isBlank(profilesJson)) {
            throw EudiHubErrors.exception(
                    SC_CONFLICT, "The realm does not configure explicit OpenID4VP authentication profiles.");
        }

        try {
            JsonNode profiles = JsonSerialization.mapper.readTree(profilesJson);
            if (profiles == null || !profiles.isArray()) {
                throw EudiHubErrors.exception(
                        SC_CONFLICT, "The realm's OpenID4VP authentication profiles are invalid.");
            }
            for (JsonNode profile : profiles) {
                if (profile.isObject() && profileId.equals(text(profile.get("id")))) {
                    ((ObjectNode) profile).put(OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG, certificate);
                    return JsonSerialization.mapper
                            .writerWithDefaultPrettyPrinter()
                            .writeValueAsString(profiles);
                }
            }
        } catch (IOException e) {
            logger.error("Could not update the OpenID4VP authentication profiles.", e);
            throw EudiHubErrors.exception(SC_CONFLICT, "The realm's OpenID4VP authentication profiles are invalid.");
        }

        throw EudiHubErrors.exception(SC_CONFLICT, "The selected OpenID4VP authentication profile no longer exists.");
    }

    private static String text(JsonNode node) {
        return node == null || !node.isTextual() ? null : node.asText();
    }
}
