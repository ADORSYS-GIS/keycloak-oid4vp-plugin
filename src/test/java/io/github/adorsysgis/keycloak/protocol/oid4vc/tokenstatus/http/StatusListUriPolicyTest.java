package io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.http;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.ReferencedTokenValidator.ReferencedTokenValidationException;
import java.util.List;
import org.junit.jupiter.api.Test;

class StatusListUriPolicyTest {

    @Test
    void permitsExactHostsAndConfiguredSubdomains() {
        List<String> hosts = StatusListUriPolicy.parseHosts("status.example.org, *.wallet.example");

        assertDoesNotThrow(() -> StatusListUriPolicy.validate("https://status.example.org/list", hosts));
        assertDoesNotThrow(() -> StatusListUriPolicy.validate("https://api.wallet.example/list", hosts));
    }

    @Test
    void wildcardDoesNotPermitApexOrSuffixLookalikes() {
        List<String> hosts = StatusListUriPolicy.parseHosts("*.example.org");

        assertThrows(
                ReferencedTokenValidationException.class,
                () -> StatusListUriPolicy.validate("https://example.org/list", hosts));
        assertThrows(
                ReferencedTokenValidationException.class,
                () -> StatusListUriPolicy.validate("https://notexample.org/list", hosts));
    }

    @Test
    void rejectsEmptyPolicyMalformedUrisAndNonHttpsDestinations() {
        assertThrows(
                ReferencedTokenValidationException.class,
                () -> StatusListUriPolicy.validate("https://example.org/list", List.of()));
        assertThrows(
                ReferencedTokenValidationException.class,
                () -> StatusListUriPolicy.validate("https://bad host/list", List.of("example.org")));
        assertThrows(
                ReferencedTokenValidationException.class,
                () -> StatusListUriPolicy.validate("http://example.org/list", List.of("example.org")));
        assertThrows(
                ReferencedTokenValidationException.class,
                () -> StatusListUriPolicy.validate("https://user@example.org/list", List.of("example.org")));
    }

    @Test
    void rejectsMalformedConfiguredPatterns() {
        IllegalStateException error = assertThrows(
                IllegalStateException.class, () -> StatusListUriPolicy.parseHosts("example.org/path"));
        assertTrue(error.getMessage().contains("Invalid status-list host pattern"));
    }
}
