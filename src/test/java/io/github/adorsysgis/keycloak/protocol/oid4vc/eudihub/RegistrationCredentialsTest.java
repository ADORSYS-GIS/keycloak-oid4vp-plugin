package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub.model.hub.HubCredential;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.keycloak.VCFormat;

class RegistrationCredentialsTest {

    @Test
    void fromRequestRejectsNullOrEmptyCredentialLists() {
        IllegalArgumentException nullFailure =
                assertThrows(IllegalArgumentException.class, () -> RegistrationCredentials.fromRequest(null));
        assertEquals("At least one credential is required for a registration certificate.", nullFailure.getMessage());

        IllegalArgumentException emptyFailure =
                assertThrows(IllegalArgumentException.class, () -> RegistrationCredentials.fromRequest(List.of()));
        assertEquals("At least one credential is required for a registration certificate.", emptyFailure.getMessage());

        HubCredential credential = credential("type-a", "sub");
        assertEquals(List.of(credential), RegistrationCredentials.fromRequest(List.of(credential)));
    }

    @Test
    void mergeCombinesClaimsForDuplicateFormatAndTypeAndPreservesFirstOccurrenceOrder() {
        HubCredential firstA = credential("type-a", "sub");
        HubCredential firstB = credential("type-b", "name");
        HubCredential secondA = credential("type-a", "username", "sub");
        HubCredential thirdC = credential("type-c", "email");
        HubCredential duplicateWithoutClaims = new HubCredential(VCFormat.SD_JWT_VC, "type-a", null);

        List<HubCredential> merged =
                RegistrationCredentials.merge(List.of(firstA, firstB, secondA, thirdC, duplicateWithoutClaims));

        assertEquals(
                List.of("type-a", "type-b", "type-c"),
                merged.stream().map(HubCredential::type).toList());
        assertEquals(
                List.of(new HubCredential.Claim(List.of("sub")), new HubCredential.Claim(List.of("username"))),
                merged.get(0).claims());
        assertEquals(firstB, merged.get(1));
        assertEquals(thirdC, merged.get(2));
    }

    @Test
    void keyAndCredentialSetKeyIgnoreCredentialAndClaimOrderAndHandleNulls() {
        HubCredential claimsSubUser = credential("type-a", "sub", "username");
        HubCredential claimsUserSub = credential("type-a", "username", "sub");
        HubCredential otherClaims = credential("type-a", "sub");

        assertEquals(
                RegistrationCredentials.key(claimsSubUser, true), RegistrationCredentials.key(claimsUserSub, true));
        assertEquals("dc+sd-jwt|type-a|sub,username", RegistrationCredentials.key(claimsSubUser, true));
        assertEquals("dc+sd-jwt|type-a", RegistrationCredentials.key(claimsSubUser, false));
        assertEquals(
                RegistrationCredentials.key(claimsSubUser, false), RegistrationCredentials.key(otherClaims, false));
        assertNotEquals(
                RegistrationCredentials.key(claimsSubUser, true), RegistrationCredentials.key(otherClaims, true));
        assertEquals(
                "dc+sd-jwt|type-a|",
                RegistrationCredentials.key(new HubCredential(VCFormat.SD_JWT_VC, "type-a", null), true));

        HubCredential typeB = credential("type-b", "name");
        List<HubCredential> originalOrder = List.of(claimsSubUser, typeB);
        List<HubCredential> reordered = List.of(typeB, claimsUserSub);
        assertEquals(
                RegistrationCredentials.credentialSetKey(originalOrder),
                RegistrationCredentials.credentialSetKey(reordered));
        assertNotEquals(
                RegistrationCredentials.credentialSetKey(originalOrder),
                RegistrationCredentials.credentialSetKey(List.of(claimsSubUser, typeB, otherClaims)));

        assertEquals("", RegistrationCredentials.credentialSetKey(null));
        assertEquals("", RegistrationCredentials.credentialSetKey(Collections.singletonList(null)));
        assertEquals(
                RegistrationCredentials.credentialSetKey(originalOrder),
                RegistrationCredentials.credentialSetKey(Arrays.asList(claimsSubUser, null, typeB)));
    }

    @Test
    void isJwtRejectsMalformedTwoPartAndBlankValues() {
        for (String malformed : List.of("", " ", "not-a-jwt", "a.b", "a..c", ".b.c", "a.b.")) {
            assertFalse(
                    RegistrationCredentials.isJwt(malformed), "Expected JWT validation to reject: [" + malformed + "]");
        }
    }

    @Test
    void registrationCertificateExpirationParsesExpAndHandlesMissingOrInvalidValues() {
        long expiration = Instant.now().plusSeconds(3600).getEpochSecond();
        String validJwt = jwtWithPayload("{\"exp\":" + expiration + "}");
        assertTrue(RegistrationCredentials.isJwt(validJwt));
        assertEquals(
                Instant.ofEpochSecond(expiration).toString(),
                RegistrationCredentials.registrationCertificateExpiration(validJwt));

        String missingExp = jwtWithPayload("{\"sub\":\"subject\"}");
        assertTrue(RegistrationCredentials.isJwt(missingExp));
        assertNull(RegistrationCredentials.registrationCertificateExpiration(missingExp));

        String nonNumericExp = jwtWithPayload("{\"exp\":\"soon\"}");
        assertTrue(RegistrationCredentials.isJwt(nonNumericExp));
        assertNull(RegistrationCredentials.registrationCertificateExpiration(nonNumericExp));

        assertNull(RegistrationCredentials.registrationCertificateExpiration("not-a-jwt"));
        assertNull(RegistrationCredentials.registrationCertificateExpiration(""));
    }

    private static HubCredential credential(String type, String... claims) {
        return new HubCredential(
                VCFormat.SD_JWT_VC,
                type,
                Arrays.stream(claims)
                        .map(claim -> new HubCredential.Claim(List.of(claim)))
                        .toList());
    }

    private static String jwtWithPayload(String payloadJson) {
        String header = base64Url("{\"alg\":\"none\"}");
        String payload = base64Url(payloadJson);
        return header + "." + payload + ".c2lnbmF0dXJl";
    }

    private static String base64Url(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }
}
