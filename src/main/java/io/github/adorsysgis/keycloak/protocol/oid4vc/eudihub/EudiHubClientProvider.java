package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import java.io.IOException;
import java.net.URI;
import org.keycloak.provider.Provider;

/**
 * Performs HTTP operations against the EUDI Hub Organization API.
 */
public interface EudiHubClientProvider extends Provider {

    JsonResponse get(String token, URI uri) throws IOException;

    JsonResponse post(String token, URI uri, Object body) throws IOException;

    /**
     * Downloads a payload of at most {@code maxBytes + 1} bytes, so callers can detect an oversized
     * response without buffering it.
     */
    DownloadResponse download(String token, URI uri, int maxBytes) throws IOException;

    /** Raw JSON response returned by the EUDI Hub. */
    record JsonResponse(int status, String body) {}

    /** Raw download response returned by the EUDI Hub; the payload is null when no body was sent. */
    record DownloadResponse(int status, byte[] payload) {}
}
