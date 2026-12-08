package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.OAuthErrorException;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;

/** Builds the error responses returned by the EUDI Hub admin endpoints. */
final class EudiHubErrors {

    private EudiHubErrors() {}

    static Response response(int status, String error, String detail) {
        return Response.status(status)
                .entity(new OAuth2ErrorRepresentation(error, detail))
                .type(MediaType.APPLICATION_JSON_TYPE)
                .build();
    }

    static Response response(Response.Status status, String error, String detail) {
        return response(status.getStatusCode(), error, detail);
    }

    static WebApplicationException exception(int status, String detail) {
        return exception(status, OAuthErrorException.SERVER_ERROR, detail);
    }

    static WebApplicationException exception(int status, String error, String detail) {
        return new WebApplicationException(detail, response(status, error, detail));
    }
}
