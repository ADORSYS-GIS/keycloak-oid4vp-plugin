package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Locale;

/** Registration certificate target kind accepted by the admin endpoint. */
public enum RegistrationKind {
    PRESENTATION("presentation"),
    ISSUANCE("issuance");

    private final String value;

    RegistrationKind(String value) {
        this.value = value;
    }

    @JsonValue
    public String value() {
        return value;
    }

    @Override
    public String toString() {
        return value;
    }

    @JsonCreator
    public static RegistrationKind from(String value) {
        String normalized = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
        return switch (normalized) {
            case "presentation" -> PRESENTATION;
            case "issuance" -> ISSUANCE;
            default ->
                throw new IllegalArgumentException(
                        "The registration certificate type must be either 'presentation' or 'issuance'.");
        };
    }
}
