package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import org.apache.http.HttpEntity;
import org.apache.http.HttpHeaders;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.entity.ContentType;
import org.apache.http.impl.client.CloseableHttpClient;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.models.KeycloakSession;
import org.keycloak.utils.MediaType;

/** Uses Keycloak's HTTP clients to call the EUDI Hub Organization API. */
final class DefaultEudiHubClientProvider implements EudiHubClientProvider {

    private static final String APPLICATION_PKIX_CERT = "application/pkix-cert";

    private static final String CERTIFICATE_ACCEPT = String.join(
            ", ",
            MediaType.APPLICATION_JWT,
            APPLICATION_PKIX_CERT,
            ContentType.APPLICATION_OCTET_STREAM.getMimeType(),
            ContentType.TEXT_PLAIN.getMimeType());

    private final KeycloakSession session;

    DefaultEudiHubClientProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public JsonResponse get(String token, URI uri) throws IOException {
        return executeJson(() -> SimpleHttp.create(session)
                .doGet(uri.toString())
                .header(HttpHeaders.ACCEPT, ContentType.APPLICATION_JSON.getMimeType())
                .auth(token)
                .asResponse());
    }

    @Override
    public JsonResponse post(String token, URI uri, Object body) throws IOException {
        return executeJson(() -> SimpleHttp.create(session)
                .doPost(uri.toString())
                .header(HttpHeaders.ACCEPT, ContentType.APPLICATION_JSON.getMimeType())
                .auth(token)
                .json(body)
                .asResponse());
    }

    @Override
    public DownloadResponse download(String token, URI uri, int maxBytes) throws IOException {
        CloseableHttpClient client =
                session.getProvider(HttpClientProvider.class).getHttpClient();
        HttpGet request = new HttpGet(uri);
        request.setHeader(HttpHeaders.ACCEPT, CERTIFICATE_ACCEPT);
        request.setHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);

        try (CloseableHttpResponse response = client.execute(request)) {
            int status = response.getStatusLine().getStatusCode();
            HttpEntity entity = response.getEntity();
            if (entity == null) {
                return new DownloadResponse(status, null);
            }
            try (InputStream stream = entity.getContent()) {
                return new DownloadResponse(status, stream.readNBytes(maxBytes + 1));
            }
        }
    }

    private static JsonResponse executeJson(JsonRequest request) throws IOException {
        try (SimpleHttpResponse response = request.execute()) {
            return new JsonResponse(response.getStatus(), response.asString());
        }
    }

    @Override
    public void close() {}

    @FunctionalInterface
    private interface JsonRequest {
        SimpleHttpResponse execute() throws IOException;
    }
}
