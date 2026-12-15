package io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.dto;

import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Statuses of an OpenID4VP authorization context.
 *
 * <p>{@link #PENDING} and {@link #IN_PROGRESS} are open (wallet has not finished).
 * {@link #PROCESSING} is a short-lived claim while an authorization response is handled.
 * {@link #SUCCESS} and {@link #ERROR} are closed.
 *
 * @author <a href="mailto:Ingrid.Kamga@adorsys.com">Ingrid Kamga</a>
 */
public enum AuthorizationContextStatus {
    PENDING("pending"),
    IN_PROGRESS("in_progress"),
    PROCESSING("processing"),
    SUCCESS("success"),
    ERROR("error");

    private final String status;

    AuthorizationContextStatus(String status) {
        this.status = status;
    }

    @JsonValue
    public String getStatus() {
        return status;
    }
}
