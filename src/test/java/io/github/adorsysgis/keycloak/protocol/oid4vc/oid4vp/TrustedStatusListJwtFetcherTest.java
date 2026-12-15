package io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp;

import static io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.ReferencedTokenValidator.ReferencedTokenValidationException;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.github.adorsysgis.keycloak.protocol.oid4vc.crypto.TestCryptoUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.http.TrustedStatusListJwtFetcher;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.broker.provider.TrustMaterialResolver;
import org.keycloak.common.VerificationException;
import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.common.util.Time;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureVerifierContext;
import org.keycloak.crypto.X509CertificateChainValidator;
import org.keycloak.jose.jwk.JWK;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.models.KeycloakSession;
import org.keycloak.truststore.TruststoreProvider;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * Test trust enforcement of retrieved status list JWTs.
 *
 * @author <a href="mailto:Ingrid.Kamga@adorsys.com">Ingrid Kamga</a>
 */
@ExtendWith(MockitoExtension.class)
public class TrustedStatusListJwtFetcherTest {

    @Mock
    KeycloakSession session;

    TrustedStatusListJwtFetcher fetcher;

    @BeforeAll
    public static void setup() {
        CryptoIntegration.init(TrustedStatusListJwtFetcherTest.class.getClassLoader());
    }

    @BeforeEach
    void before() throws Exception {
        // Mock SignatureProvider for ES256
        setupSignatureMock(Algorithm.ES256);

        // Mock TruststoreProvider for PKIX validation
        TruststoreProvider truststoreProvider = Mockito.mock(TruststoreProvider.class);
        Mockito.lenient().when(session.getProvider(TruststoreProvider.class)).thenReturn(truststoreProvider);
        Mockito.lenient().when(truststoreProvider.getTruststore()).thenReturn(Mockito.mock(KeyStore.class));
        Mockito.lenient().when(truststoreProvider.getRootCertificates()).thenReturn(Collections.emptyMap());
        Mockito.lenient().when(truststoreProvider.getIntermediateCertificates()).thenReturn(Collections.emptyMap());

        fetcher = new MockTrustedStatusListJwtFetcher(session);

        // Set validation time to be within new test certificates validity
        int currentTime = (int) (System.currentTimeMillis() / 1000);
        int targetTime = currentTime + 3600; // 1 hour from now
        Time.setOffset(targetTime - currentTime);
    }

    @AfterEach
    void after() {
        Time.setOffset(0);
    }

    @Test
    public void shouldAcceptTrustedStatusListJwts() throws Exception {
        String uri = "https://example.com/status-list-jwt";
        setupTrustForStatusListJwt();
        assertDoesNotThrow(() -> fetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
    }

    @Test
    public void shouldRejectDisallowedHostBeforeFetching() {
        AtomicBoolean requested = new AtomicBoolean();
        TrustedStatusListJwtFetcher guardedFetcher = new MockTrustedStatusListJwtFetcher(session) {
            @Override
            protected String fetchStatusListFromUri(String uri) {
                requested.set(true);
                return "";
            }
        };

        assertThrows(
                ReferencedTokenValidationException.class,
                () -> guardedFetcher.fetchStatusListJwt(
                        "https://blocked.example/status-list", null, List.of("allowed.example")));
        assertFalse(requested.get(), "A disallowed status-list destination must not be requested");
    }

    @Test
    public void shouldRejectMalformedUriBeforeFetching() {
        AtomicBoolean requested = new AtomicBoolean();
        TrustedStatusListJwtFetcher guardedFetcher = new MockTrustedStatusListJwtFetcher(session) {
            @Override
            protected String fetchStatusListFromUri(String uri) {
                requested.set(true);
                return "";
            }
        };

        assertThrows(
                ReferencedTokenValidationException.class,
                () -> guardedFetcher.fetchStatusListJwt(
                        "https://bad host/status-list", null, List.of("allowed.example")));
        assertFalse(requested.get(), "A malformed status-list URI must not be requested");
    }

    @Test
    public void shouldAcceptStatusListTrustedByConfiguredProvider() throws Exception {
        String aliases = "status-list-trust";
        TrustMaterialResolver resolver = mock(TrustMaterialResolver.class);
        JWSInput statusListJws =
                new JWSInput(MockTrustedStatusListJwtFetcher.exampleStatusListJwt("/tokenstatus/status-list-jwt.txt"));
        List<X509Certificate> certificateChain = X509CertificateChainValidator.decodeCertificateChain(
                statusListJws.getHeader().getX5c());
        // A provider's returned JWK is only a trust decision, not the verification key source.
        JWK trustedKey =
                X509CertificateChainValidator.toJwk(certificateChain.getLast(), Algorithm.ES256, certificateChain);
        when(resolver.validateX509Chain(eq(session), eq(aliases), any(), anyList(), eq(Algorithm.ES256)))
                .thenReturn(trustedKey);

        SignatureProvider signatureProvider = mock(SignatureProvider.class);
        SignatureVerifierContext signatureVerifier = mock(SignatureVerifierContext.class);
        when(session.getProvider(SignatureProvider.class, Algorithm.ES256)).thenReturn(signatureProvider);
        when(signatureProvider.verifier(any(KeyWrapper.class))).thenReturn(signatureVerifier);
        when(signatureVerifier.verify(any(), any())).thenReturn(true);
        TrustedStatusListJwtFetcher providerFetcher = new MockTrustedStatusListJwtFetcher(session, resolver);

        assertDoesNotThrow(() -> providerFetcher.fetchStatusListJwt(
                "https://example.com/status-list-jwt", aliases, List.of("example.com")));

        ArgumentCaptor<KeyWrapper> keyCaptor = ArgumentCaptor.forClass(KeyWrapper.class);
        Mockito.verify(signatureProvider).verifier(keyCaptor.capture());
        assertEquals(
                certificateChain.getFirst().getPublicKey(), keyCaptor.getValue().getPublicKey());
    }

    @Test
    public void shouldRejectCaLeafEvenWhenProviderTrustsChain() throws Exception {
        String aliases = "status-list-trust";
        KeyPair caKeyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate caCertificate = TestCryptoUtils.createSelfSignedCaCert(caKeyPair);
        String jwt = createJwtWithX5c(caCertificate, caCertificate);
        TrustMaterialResolver resolver = mock(TrustMaterialResolver.class);
        when(resolver.validateX509Chain(eq(session), eq(aliases), any(), anyList(), eq(Algorithm.ES256)))
                .thenReturn(mock(JWK.class));
        TrustedStatusListJwtFetcher providerFetcher = new MockTrustedStatusListJwtFetcher(session, resolver) {
            @Override
            protected String fetchStatusListFromUri(String uri) {
                return jwt;
            }
        };

        ReferencedTokenValidationException error = assertThrows(
                ReferencedTokenValidationException.class,
                () -> providerFetcher.fetchStatusListJwt(
                        "https://example.com/status-list-jwt", aliases, List.of("example.com")));

        assertEquals("Leaf certificate validation failed", error.getMessage());
        assertEquals("Leaf certificate must not be a CA", error.getCause().getMessage());
    }

    @Test
    public void shouldNotFallBackToGlobalTruststoreWhenProvidersAreConfigured() throws Exception {
        String aliases = "missing-x509-trust";
        setupTrustForStatusListJwt();
        TrustMaterialResolver resolver = mock(TrustMaterialResolver.class);
        when(resolver.validateX509Chain(eq(session), eq(aliases), any(), anyList(), eq(Algorithm.ES256)))
                .thenReturn(null);
        TrustedStatusListJwtFetcher providerFetcher = new MockTrustedStatusListJwtFetcher(session, resolver);

        ReferencedTokenValidationException error = assertThrows(
                ReferencedTokenValidationException.class,
                () -> providerFetcher.fetchStatusListJwt(
                        "https://example.com/status-list-jwt", aliases, List.of("example.com")));

        assertEquals("No configured trust-material identity provider supplied X.509 trust", error.getMessage());
    }

    @Test
    public void shouldRejectProviderValidationFailureWithoutTruststoreFallback() throws Exception {
        String aliases = "untrusted-provider";
        setupTrustForStatusListJwt();
        TrustMaterialResolver resolver = mock(TrustMaterialResolver.class);
        when(resolver.validateX509Chain(eq(session), eq(aliases), any(), anyList(), eq(Algorithm.ES256)))
                .thenThrow(new VerificationException("untrusted chain"));
        TrustedStatusListJwtFetcher providerFetcher = new MockTrustedStatusListJwtFetcher(session, resolver);

        ReferencedTokenValidationException error = assertThrows(
                ReferencedTokenValidationException.class,
                () -> providerFetcher.fetchStatusListJwt(
                        "https://example.com/status-list-jwt", aliases, List.of("example.com")));

        assertEquals(
                "Status List JWT x5c validation through configured trust-material providers failed",
                error.getMessage());
        assertEquals("untrusted chain", error.getCause().getMessage());
    }

    @Test
    public void shouldRejectNonHttpsURIs() {
        String uri = "http://example.com/status-list-jwt";
        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> fetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertEquals("Status List JWT URI must be an absolute HTTPS URI", e.getMessage());
    }

    @Test
    public void shouldRejectInvalidStatusListJwts_NoX5C() {
        String uri = "https://example.com/status-list-jwt+no-x5c";
        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> fetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertEquals("Could not extract verifier from X5C certificate chain", e.getMessage());
        assertTrue(e.getCause().getMessage().contains("x5c header"));
    }

    @Test
    public void shouldRejectInvalidStatusListJwts_InvalidSignature() throws Exception {
        String uri = "https://example.com/status-list-jwt+invalid-signature";
        String statusListJwt = MockTrustedStatusListJwtFetcher.exampleStatusListJwt(
                "/tokenstatus/status-list-jwt+invalid-signature.txt");
        setupTrustForJwt(statusListJwt);
        setupSignatureMock(Algorithm.ES256, false);
        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> fetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertEquals("Invalid JWS signature", e.getMessage());
    }

    @Test
    public void shouldRejectUntrustedStatusListJwts() {
        String uri = "https://example.com/status-list-jwt";

        // Ensure truststore has no roots
        TruststoreProvider truststoreProvider = session.getProvider(TruststoreProvider.class);
        Mockito.when(truststoreProvider.getRootCertificates()).thenReturn(Map.of());

        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> fetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertTrue(e.getMessage().contains("No trusted root certificates available for validation"));
    }

    @Test
    public void shouldRejectWhenTruststoreProviderMissing() {
        String uri = "https://example.com/status-list-jwt";

        // Simulate Keycloak returning no TruststoreProvider
        Mockito.when(session.getProvider(TruststoreProvider.class)).thenReturn(null);

        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> fetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertEquals("No Keycloak global truststore configured; cannot validate certificate chain", e.getMessage());
    }

    @Test
    public void shouldRejectWhenTruststoreIsEmpty() {
        String uri = "https://example.com/status-list-jwt";

        // Simulate a configured TruststoreProvider whose underlying truststore is null
        TruststoreProvider truststoreProvider = Mockito.mock(TruststoreProvider.class);
        Mockito.when(session.getProvider(TruststoreProvider.class)).thenReturn(truststoreProvider);
        Mockito.when(truststoreProvider.getTruststore()).thenReturn(null);

        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> fetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertEquals("No Keycloak global truststore configured; cannot validate certificate chain", e.getMessage());
    }

    @Test
    public void shouldRejectExpiredCertificate() throws Exception {
        String uri = "https://example.com/status-list-jwt";
        setupTrustForStatusListJwt();

        // Move time far into the future
        Time.setOffset(1000000000);

        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> fetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertTrue(e.getMessage().contains("Certificate chain validation failed"));
        assertHasCause(e, CertificateExpiredException.class);
    }

    @Test
    public void shouldRejectExcessivelyLongChains() throws Exception {
        String uri = "https://example.com/long-chain";

        String baseJwt = MockTrustedStatusListJwtFetcher.exampleStatusListJwt("/tokenstatus/status-list-jwt.txt");
        JWSInput jws = new JWSInput(baseJwt);

        List<String> x5c = IntStream.range(0, 10)
                .mapToObj(i -> jws.getHeader().getX5c().get(0))
                .collect(Collectors.toList());

        String longChainHeader = Base64.getEncoder()
                .encodeToString(String.format(
                                "{\"alg\":\"ES256\",\"x5c\":%s}",
                                x5c.stream().map(s -> "\"" + s + "\"").collect(Collectors.joining(",", "[", "]")))
                        .getBytes());

        String fakeJwt = longChainHeader + "." + jws.getEncodedContent() + "." + jws.getEncodedSignature();

        TrustedStatusListJwtFetcher customFetcher = new MockTrustedStatusListJwtFetcher(session) {
            @Override
            protected String fetchStatusListFromUri(String u) {
                return fakeJwt;
            }
        };

        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> customFetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertTrue(e.getMessage().contains("Certificate chain too long"));
    }

    @Test
    public void shouldRejectLeafAsCA() throws Exception {
        String uri = "https://example.com/leaf-as-ca";

        // Create a leaf certificate that is also a CA (BasicConstraints: CA=true)
        KeyPair caKp = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate caCert = TestCryptoUtils.createSelfSignedCaCert(caKp);

        KeyPair leafKp = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate leafCert = TestCryptoUtils.createLeafCert(
                leafKp, caKp, caCert, "CN=LeafAsCA", true, KeyUsage.digitalSignature | KeyUsage.keyCertSign);

        final String jwt = createJwtWithX5c(leafCert, caCert);
        TrustedStatusListJwtFetcher customFetcher = new MockTrustedStatusListJwtFetcher(session) {
            @Override
            protected String fetchStatusListFromUri(String u) {
                return jwt;
            }
        };

        // Setup trust in the CA
        TruststoreProvider truststoreProvider = session.getProvider(TruststoreProvider.class);
        Mockito.when(truststoreProvider.getRootCertificates())
                .thenReturn(Map.of(caCert.getSubjectX500Principal(), List.of(caCert)));

        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> customFetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertEquals("Leaf certificate must not be a CA", e.getCause().getMessage());
    }

    @Test
    public void shouldRejectMissingKeyUsage() throws Exception {
        String uri = "https://example.com/missing-key-usage";

        // Create a leaf certificate missing Digital Signature KeyUsage
        KeyPair caKp = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate caCert = TestCryptoUtils.createSelfSignedCaCert(caKp);

        KeyPair leafKp = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        // Using only KeyAgreement, which is NOT DigitalSignature
        X509Certificate leafCert =
                TestCryptoUtils.createLeafCert(leafKp, caKp, caCert, "CN=NoUsage", false, KeyUsage.keyAgreement);

        final String jwt = createJwtWithX5c(leafCert, caCert);
        TrustedStatusListJwtFetcher customFetcher = new MockTrustedStatusListJwtFetcher(session) {
            @Override
            protected String fetchStatusListFromUri(String u) {
                return jwt;
            }
        };

        // Setup trust in the CA
        TruststoreProvider truststoreProvider = session.getProvider(TruststoreProvider.class);
        Mockito.when(truststoreProvider.getRootCertificates())
                .thenReturn(Map.of(caCert.getSubjectX500Principal(), List.of(caCert)));

        var e = assertThrows(
                ReferencedTokenValidationException.class,
                () -> customFetcher.fetchStatusListJwt(uri, null, List.of("example.com")));
        assertEquals(
                "Leaf certificate missing Digital Signature KeyUsage",
                e.getCause().getMessage());
    }

    private String createJwtWithX5c(X509Certificate leaf, X509Certificate ca) throws Exception {
        String jsonHeader = String.format(
                "{\"alg\":\"ES256\",\"x5c\":[\"%s\",\"%s\"]}",
                Base64.getEncoder().encodeToString(leaf.getEncoded()),
                Base64.getEncoder().encodeToString(ca.getEncoded()));
        String header =
                Base64.getUrlEncoder().withoutPadding().encodeToString(jsonHeader.getBytes(StandardCharsets.UTF_8));
        return header + ".eyJlcnJvciI6Im5vdCBhIHJlYWwgcGF5bG9hZCJ9.c2lnbmF0dXJl";
    }

    /* ------------------ Helpers ------------------ */

    private void setupTrustForStatusListJwt() throws Exception {
        String statusListJwt = MockTrustedStatusListJwtFetcher.exampleStatusListJwt("/tokenstatus/status-list-jwt.txt");
        setupTrustForJwt(statusListJwt);
    }

    private void setupTrustForJwt(String jwt) throws Exception {
        JWSInput jws = new JWSInput(jwt);
        List<String> x5cList = jws.getHeader().getX5c();

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate root = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(Base64.getDecoder().decode(x5cList.get(x5cList.size() - 1))));

        TruststoreProvider truststoreProvider = session.getProvider(TruststoreProvider.class);
        Mockito.lenient()
                .when(truststoreProvider.getRootCertificates())
                .thenReturn(Map.of(root.getSubjectX500Principal(), List.of(root)));
    }

    private void setupSignatureMock(String alg) throws Exception {
        setupSignatureMock(alg, true);
    }

    private void setupSignatureMock(String alg, boolean valid) throws Exception {
        SignatureProvider signatureProvider = Mockito.mock(SignatureProvider.class);
        Mockito.lenient()
                .when(session.getProvider(SignatureProvider.class, alg))
                .thenReturn(signatureProvider);

        Mockito.lenient()
                .when(signatureProvider.verifier(Mockito.any(KeyWrapper.class)))
                .thenAnswer(invocation -> {
                    SignatureVerifierContext verifier = Mockito.mock(SignatureVerifierContext.class);
                    Mockito.lenient()
                            .when(verifier.verify(Mockito.any(), Mockito.any()))
                            .thenReturn(valid);
                    return verifier;
                });
    }

    /* ------------------ Mock Fetcher ------------------ */
    public static class MockTrustedStatusListJwtFetcher extends TrustedStatusListJwtFetcher {
        public MockTrustedStatusListJwtFetcher(KeycloakSession session) {
            super(session);
        }

        public MockTrustedStatusListJwtFetcher(KeycloakSession session, TrustMaterialResolver trustMaterialResolver) {
            super(session, trustMaterialResolver);
        }

        @Override
        protected String fetchStatusListFromUri(String uri) {
            String path;
            try {
                path = new URI(uri).getPath();
            } catch (URISyntaxException e) {
                throw new IllegalArgumentException("Invalid URI: " + uri, e);
            }
            if (path == null || path.isEmpty()) {
                throw new IllegalArgumentException("Empty resource");
            }
            String resource = path.substring(path.lastIndexOf('/') + 1);
            return exampleStatusListJwt(String.format("/tokenstatus/%s.txt", resource));
        }

        public static String exampleStatusListJwt(String filename) {
            try (InputStream stream = MockTrustedStatusListJwtFetcher.class.getResourceAsStream(filename)) {
                if (stream == null) throw new IllegalArgumentException("Resource not found: " + filename);
                return new String(stream.readAllBytes(), StandardCharsets.UTF_8).replaceAll("\\R", "");
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }
    }

    private void assertHasCause(Throwable t, Class<? extends Throwable> expected) {
        Throwable cause = t;
        while (cause != null) {
            if (expected.isInstance(cause)) {
                return;
            }
            cause = cause.getCause();
        }
        throw new AssertionError("Expected cause of type " + expected.getName() + " but it was not found in the chain");
    }
}
