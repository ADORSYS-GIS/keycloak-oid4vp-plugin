package io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.http;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.ReferencedTokenValidator.ReferencedTokenValidationException;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.http.client.methods.HttpRequestBase;
import org.apache.http.client.methods.HttpUriRequest;
import org.apache.http.impl.client.CloseableHttpClient;
import org.junit.jupiter.api.Test;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.KeycloakSession;

class SimpleStatusListJwtFetcherTest {

    @Test
    void disablesAutomaticRedirectsOnTheOutgoingRequest() throws Exception {
        KeycloakSession session = mock(KeycloakSession.class);
        HttpClientProvider provider = mock(HttpClientProvider.class);
        CloseableHttpClient client = mock(CloseableHttpClient.class);
        when(session.getProvider(HttpClientProvider.class)).thenReturn(provider);
        when(provider.getHttpClient()).thenReturn(client);

        AtomicReference<HttpRequestBase> request = new AtomicReference<>();
        doAnswer(invocation -> {
                    request.set(invocation.getArgument(0));
                    throw new IOException("stop before network access");
                })
                .when(client)
                .execute(any(HttpUriRequest.class));

        SimpleStatusListJwtFetcher fetcher = new SimpleStatusListJwtFetcher(session);
        assertThrows(
                ReferencedTokenValidationException.class,
                () -> fetcher.fetchStatusListJwt(
                        "https://status.example.org/list", null, List.of("status.example.org")));

        assertFalse(request.get().getConfig().isRedirectsEnabled());
    }
}
