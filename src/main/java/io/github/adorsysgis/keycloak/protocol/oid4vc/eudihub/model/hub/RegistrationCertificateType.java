package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Locale;

/** The EUDI Hub object a registration certificate is issued for. */
public enum RegistrationCertificateType {
    CREDENTIAL_REQUEST("credentialRequest"),
    CREDENTIAL_ISSUANCE("credentialIssuance");

    private final String value;

    RegistrationCertificateType(String value) {
        this.value = value;
    }

    /** The value used by the EUDI Hub API. */
    @JsonValue
    public String value() {
        return value;
    }

    @JsonCreator
    public static RegistrationCertificateType from(String value) {
        if (value == null) {
            return null;
        }

        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "credentialrequest" -> CREDENTIAL_REQUEST;
            case "credentialissuance" -> CREDENTIAL_ISSUANCE;
            default -> throw new IllegalArgumentException("Unknown EUDI Hub registration certificate type: " + value);
        };
    }
}
