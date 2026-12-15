package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.HubCredential;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.jose.jws.JWSInputException;
import org.keycloak.utils.StringUtil;

/** Credential-set helpers for EUDI Hub registration. */
final class RegistrationCredentials {

    private RegistrationCredentials() {}

    /**
     * Returns the credentials requested by the admin UI, merged by format and type.
     *
     * @throws IllegalArgumentException if no credentials were requested
     */
    static List<HubCredential> fromRequest(List<HubCredential> requested) {
        if (requested == null || requested.isEmpty()) {
            throw new IllegalArgumentException("At least one credential is required for a registration certificate.");
        }
        return merge(requested);
    }

    /**
     * Merges credentials with the same format and type, combining their claim paths into one
     * superset. Ordering follows the first occurrence.
     */
    static List<HubCredential> merge(List<HubCredential> credentials) {
        Map<String, HubCredential> merged = new LinkedHashMap<>();
        for (HubCredential credential : credentials) {
            String credentialKey = key(credential, false);
            HubCredential existing = merged.get(credentialKey);
            if (existing == null) {
                merged.put(credentialKey, credential);
                continue;
            }
            if (existing.claims() == null && credential.claims() == null) {
                continue;
            }

            Map<String, HubCredential.Claim> claims = new LinkedHashMap<>();
            Stream.concat(
                            existing.claims() == null ? Stream.empty() : existing.claims().stream(),
                            credential.claims() == null ? Stream.empty() : credential.claims().stream())
                    .filter(claim -> claim != null && claim.path() != null)
                    .forEach(claim -> claims.putIfAbsent(String.join("/", claim.path()), claim));
            merged.put(
                    credentialKey, new HubCredential(existing.format(), existing.type(), List.copyOf(claims.values())));
        }
        return List.copyOf(merged.values());
    }

    /**
     * Builds an identifying key for a single credential, for example {@code vc+sd-jwt|pid|age,given_name}.
     *
     * <p>The key always contains the format and type. When {@code includeClaims} is {@code true}, it
     * also contains the sorted claim paths, so credentials differ by the claims they request. When
     * it is {@code false}, only the format and type matter, which is useful for matching credential
     * issuances because those do not carry claims.
     *
     * @param credential the credential to build a key for
     * @param includeClaims whether the claim paths are part of the key
     * @return the credential key
     */
    static String key(HubCredential credential, boolean includeClaims) {
        return credential.format()
                + "|"
                + credential.type()
                + (includeClaims ? "|" + claimPathKey(credential.claims()) : "");
    }

    /**
     * Builds a stable key for a whole credential list by sorting the per-credential keys and joining
     * them with {@code |}. Because the keys are sorted, the result does not depend on the order of
     * the list, which makes it usable for comparing two requested credential sets.
     *
     * <p>Claims are always part of the keys. A {@code null} list yields an empty string, and
     * {@code null} entries in the list are ignored.
     *
     * @param credentials the credentials to build a key for, may be {@code null}
     * @return the credential-set key, or an empty string if there are no credentials
     */
    static String credentialSetKey(List<HubCredential> credentials) {
        if (credentials == null) {
            return "";
        }
        return credentials.stream()
                .filter(Objects::nonNull)
                .map(credential -> key(credential, true))
                .sorted()
                .collect(Collectors.joining("|"));
    }

    /**
     * Builds the claim part of a credential key. Each claim path is joined into a string with
     * {@code /} between its segments, and the resulting paths are sorted and joined with commas.
     * Sorting makes the key independent of the order in which the claims are listed.
     *
     * <p>Returns an empty string if there are no claims. {@code null} claims and claims with a
     * {@code null} path are ignored.
     *
     * @param claims the claims to build a key for, may be {@code null}
     * @return the claim-path key, or an empty string if there are no usable claims
     */
    private static String claimPathKey(List<HubCredential.Claim> claims) {
        if (claims == null) {
            return "";
        }
        return claims.stream()
                .filter(claim -> claim != null && claim.path() != null)
                .map(claim -> String.join("/", claim.path()))
                .sorted()
                .collect(Collectors.joining(","));
    }

    /** Returns whether the value is a signed JWT in compact serialization. */
    static boolean isJwt(String value) {
        try {
            JWSInput jwt = new JWSInput(value);
            return StringUtil.isNotBlank(jwt.getEncodedHeader())
                    && StringUtil.isNotBlank(jwt.getEncodedContent())
                    && StringUtil.isNotBlank(jwt.getEncodedSignature());
        } catch (JWSInputException e) {
            return false;
        }
    }

    /** Returns the JWT's {@code exp} claim as an ISO-8601 instant, or {@code null} if absent. */
    static String registrationCertificateExpiration(String jwt) {
        if (!isJwt(jwt)) {
            return null;
        }
        try {
            JsonNode payload = new JWSInput(jwt).readJsonContent(JsonNode.class);
            JsonNode expires = payload == null ? null : payload.get("exp");
            return expires != null && expires.canConvertToLong()
                    ? Instant.ofEpochSecond(expires.asLong()).toString()
                    : null;
        } catch (JWSInputException e) {
            return null;
        }
    }
}
