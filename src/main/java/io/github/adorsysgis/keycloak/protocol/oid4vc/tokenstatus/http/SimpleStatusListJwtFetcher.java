package io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.http;

import io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.ReferencedTokenValidator.ReferencedTokenValidationException;
import java.util.List;
import org.apache.http.client.config.RequestConfig;
import org.keycloak.Config;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.models.KeycloakSession;
import org.keycloak.utils.StringUtil;

/**
 * Simple implementation of StatusListJwtFetcher for token status list validation.
 *
 * @author <a href="mailto:Forkim.Akwichek@adorsys.com">Forkim Akwichek</a>
 */
public class SimpleStatusListJwtFetcher implements StatusListJwtFetcher {

    /**
     * Accept header value for Status List JWT format.
     * Used when requesting Status List Tokens from status list servers.
     */
    public static final String STATUS_LIST_JWT_ACCEPT_HEADER = "application/statuslist+jwt";

    protected final KeycloakSession session;

    public SimpleStatusListJwtFetcher(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String fetchStatusListJwt(String uri) throws ReferencedTokenValidationException {
        return fetchStatusListJwt(uri, null, List.of());
    }

    @Override
    public String fetchStatusListJwt(
            String uri, String trustMaterialProviderAliases, List<String> allowedHostPatterns)
            throws ReferencedTokenValidationException {
        if (StringUtil.isNotBlank(trustMaterialProviderAliases)) {
            throw new ReferencedTokenValidationException(
                    "This Status List JWT fetcher does not support trust-material identity providers");
        }
        StatusListUriPolicy.validate(uri, allowedHostPatterns);
        return fetchStatusListFromUri(uri);
    }

    protected String fetchStatusListFromUri(String uri) throws ReferencedTokenValidationException {
        try {
            // Apply Keycloak's configured timeout values while explicitly disabling automatic
            // redirects. Redirects must be rejected so a permitted URL cannot redirect outside
            // the destination policy.
            Config.Scope httpConfig = Config.scope("connectionsHttpClient", "default");
            long socketTimeout = httpConfig.getLong("socket-timeout-millis", 5000L);
            long connectTimeout = httpConfig.getLong("establish-connection-timeout-millis", -1L);
            long connectionRequestTimeout = httpConfig.getLong("connection-request-timeout-millis", 5000L);
            RequestConfig requestConfig = RequestConfig.custom()
                    .setRedirectsEnabled(false)
                    .setSocketTimeout(toIntTimeout(socketTimeout))
                    .setConnectTimeout(toIntTimeout(connectTimeout))
                    .setConnectionRequestTimeout(toIntTimeout(connectionRequestTimeout))
                    .build();

            return SimpleHttp.create(session)
                    .withRequestConfig(requestConfig)
                    .doGet(uri)
                    .header("Accept", STATUS_LIST_JWT_ACCEPT_HEADER)
                    .asString();
        } catch (Exception e) {
            throw new ReferencedTokenValidationException(
                    String.format("Error retrieving or parsing Status List JWT from URI: %s", uri), e);
        }
    }

    private static int toIntTimeout(long timeout) {
        return timeout > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) timeout;
    }
}
