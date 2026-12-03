package io.github.adorsysgis.keycloak.protocol.oid4vc.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.sun.net.httpserver.HttpServer;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.keycloak.common.VerificationException;
import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.common.util.Time;

/**
 * Tests {@link PKIXVerificationUtil} against the D-TRUST test chain in
 * {@code src/test/resources/tokenstatus/de-pid-provider-test.pem} (leaf, intermediate, root).
 *
 * <p>Trust certificates can be passed as root or as intermediate. A certificate passed as a
 * root is trusted as a root - self-signed or not - and root trust prevails if the same
 * certificate is also listed as an intermediate. The presented chain is only valid when it
 * chains up to a trusted root, using intermediates to bridge missing links. Trusting no
 * root at all is always invalid.
 */
class PKIXVerificationUtilTest {

    // The validation date, pinned to October 2026. It must fall within the validity period of
    // every certificate in the de-pid-provider-test.pem fixture so the tests exercise chain
    // building rather than expiry; adjust it if the fixture certificates are regenerated.
    private static final int OCT_2026_EPOCH_SECONDS = 1790812800;

    private static X509Certificate leaf;
    private static X509Certificate intermediate;
    private static X509Certificate root;
    private static X509Certificate unrelated;

    // Locally generated trust anchors sharing a de-pid chain issuer DN, valid around the
    // pinned validation date.
    private static X509Certificate sameDnCa;
    private static X509Certificate bogusRoot;

    // A generated chain whose intermediate has expired while the leaf it issued is still
    // valid, so an expired intermediate bridged in from the store must be rejected.
    private static X509Certificate validRootForIntermediate;
    private static X509Certificate expiredIntermediate;
    private static X509Certificate leafUnderExpiredIntermediate;

    @BeforeAll
    static void setup() throws Exception {
        CryptoIntegration.init(PKIXVerificationUtilTest.class.getClassLoader());
        List<X509Certificate> chain = readTestChain();
        leaf = chain.get(0);
        intermediate = chain.get(1);
        root = chain.get(2);

        // An unrelated certificate for testing scenarios
        KeyPair unrelatedKeyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        unrelated = TestCryptoUtils.createSelfSignedCaCert(unrelatedKeyPair);

        // Trust anchors whose subjects match a de-pid chain issuer DN but hold a different
        // key, so the presented-chain order step passes by name and the signature check has
        // to reject the link.
        Date notBefore = oct2026(-32);
        Date notAfter = oct2026(32);
        KeyPair sameDnCaKeyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        sameDnCa = TestCryptoUtils.createLeafCert(
                sameDnCaKeyPair,
                sameDnCaKeyPair,
                null,
                intermediate.getSubjectX500Principal().getName(),
                true,
                KeyUsage.keyCertSign | KeyUsage.digitalSignature,
                notBefore,
                notAfter);
        KeyPair bogusRootKeyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        bogusRoot = TestCryptoUtils.createLeafCert(
                bogusRootKeyPair,
                bogusRootKeyPair,
                null,
                root.getSubjectX500Principal().getName(),
                true,
                KeyUsage.keyCertSign | KeyUsage.digitalSignature,
                notBefore,
                notAfter);

        // A leaf that stays valid after its intermediate has expired, bridged in from the
        // intermediate store rather than presented, so an expired bridged intermediate must
        // be rejected.
        KeyPair validRootKeyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        validRootForIntermediate = TestCryptoUtils.createLeafCert(
                validRootKeyPair,
                validRootKeyPair,
                null,
                "CN=Valid Root CA",
                true,
                KeyUsage.keyCertSign | KeyUsage.digitalSignature,
                oct2026(-40),
                oct2026(40));
        KeyPair expiredIntermediateKeyPair = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        expiredIntermediate = TestCryptoUtils.createLeafCert(
                expiredIntermediateKeyPair,
                validRootKeyPair,
                validRootForIntermediate,
                "CN=Expired Intermediate CA",
                true,
                KeyUsage.keyCertSign | KeyUsage.digitalSignature,
                oct2026(-40),
                oct2026(-10));
        KeyPair leafUnderExpiredIntermediateKeyPair =
                TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        leafUnderExpiredIntermediate = TestCryptoUtils.createLeafCert(
                leafUnderExpiredIntermediateKeyPair,
                expiredIntermediateKeyPair,
                expiredIntermediate,
                "CN=Leaf under expired intermediate",
                false,
                KeyUsage.digitalSignature,
                oct2026(-5),
                oct2026(5));
    }

    @AfterEach
    void tearDown() {
        Time.setOffset(0);
        CrlDistributionPointFetcher.clearCache();
    }

    @Test
    void shouldRejectRevokedLeafAndCacheCrlsWhenEnforcementIsEnabled() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        try (CrlTestServer server = new CrlTestServer(requests)) {
            RevocationFixture fixture = revocationFixture(server.baseUrl(), true, false);
            server.serve("/root.crl", fixture.rootCrl().getEncoded());
            server.serve("/intermediate.crl", fixture.intermediateCrl().getEncoded());

            CertificateRevocationPolicy policy = new CertificateRevocationPolicy(true, 1000, 1000, 60);
            assertThrows(
                    VerificationException.class,
                    () -> PKIXVerificationUtil.validateChain(
                            List.of(fixture.leaf(), fixture.intermediate()),
                            List.of(fixture.root()),
                            List.of(),
                            policy));
            assertThrows(
                    VerificationException.class,
                    () -> PKIXVerificationUtil.validateChain(
                            List.of(fixture.leaf(), fixture.intermediate()),
                            List.of(fixture.root()),
                            List.of(),
                            policy));

            assertEquals(2, requests.get());
        }
    }

    @Test
    void shouldRejectRevokedIntermediateWhenEnforcementIsEnabled() throws Exception {
        try (CrlTestServer server = new CrlTestServer(new AtomicInteger())) {
            RevocationFixture fixture = revocationFixture(server.baseUrl(), false, true);
            server.serve("/root.crl", fixture.rootCrl().getEncoded());
            server.serve("/intermediate.crl", fixture.intermediateCrl().getEncoded());

            assertThrows(
                    VerificationException.class,
                    () -> PKIXVerificationUtil.validateChain(
                            List.of(fixture.leaf()),
                            List.of(fixture.root()),
                            List.of(fixture.intermediate()),
                            new CertificateRevocationPolicy(true, 1000, 1000, 60)));
        }
    }

    @Test
    void shouldFailClosedWhenCrlResponderIsUnavailable() throws Exception {
        RevocationFixture fixture = revocationFixture("http://127.0.0.1:1", false, false);
        VerificationException error = assertThrows(
                VerificationException.class,
                () -> PKIXVerificationUtil.validateChain(
                        List.of(fixture.leaf(), fixture.intermediate()),
                        List.of(fixture.root()),
                        List.of(),
                        new CertificateRevocationPolicy(true, 100, 100, 60)));
        assertEquals("Certificate chain validation failed", error.getMessage());
    }

    @Test
    void shouldFailClosedWhenCrlResponderExceedsReadTimeout() throws Exception {
        try (CrlTestServer server = new CrlTestServer(new AtomicInteger())) {
            RevocationFixture fixture = revocationFixture(server.baseUrl(), false, false);
            server.serve("/root.crl", fixture.rootCrl().getEncoded(), 300);
            server.serve("/intermediate.crl", fixture.intermediateCrl().getEncoded());

            assertThrows(
                    VerificationException.class,
                    () -> PKIXVerificationUtil.validateChain(
                            List.of(fixture.leaf(), fixture.intermediate()),
                            List.of(fixture.root()),
                            List.of(),
                            new CertificateRevocationPolicy(true, 100, 50, 60)));
        }
    }

    @Test
    void shouldKeepOfflineValidationUsableWhenEnforcementIsDisabled() throws Exception {
        RevocationFixture fixture = revocationFixture("http://127.0.0.1:1", true, true);
        assertDoesNotThrow(() -> PKIXVerificationUtil.validateChain(
                List.of(fixture.leaf(), fixture.intermediate()),
                List.of(fixture.root()),
                List.of(),
                CertificateRevocationPolicy.disabled()));
    }

    @Test
    void shouldDecodeBase64EncodedCertificateChain() throws Exception {
        List<String> encodedChain = List.of(
                Base64.getEncoder().encodeToString(leaf.getEncoded()),
                Base64.getEncoder().encodeToString(intermediate.getEncoded()));

        assertEquals(list(leaf, intermediate), PKIXVerificationUtil.decodeBase64Chain(encodedChain));
    }

    @Test
    void shouldRejectMalformedBase64Certificate() {
        VerificationException error = assertThrows(
                VerificationException.class, () -> PKIXVerificationUtil.decodeBase64Chain(List.of("not-base64")));

        assertEquals("Failed to parse X.509 certificate", error.getMessage());
    }

    @Test
    void shouldRejectBase64EncodedInvalidCertificate() {
        String invalidCertificate =
                Base64.getEncoder().encodeToString("not a certificate".getBytes(StandardCharsets.UTF_8));

        VerificationException error = assertThrows(
                VerificationException.class, () -> PKIXVerificationUtil.decodeBase64Chain(List.of(invalidCertificate)));

        assertEquals("Failed to parse X.509 certificate", error.getMessage());
    }

    private void pinTimeToOctober2026() {
        pinTimeTo(new Date(OCT_2026_EPOCH_SECONDS * 1000L));
    }

    private void pinTimeTo(Date target) {
        long offsetSeconds = target.getTime() / 1000 - System.currentTimeMillis() / 1000;
        Time.setOffset((int) offsetSeconds);
    }

    private static Date oct2026(long dayOffset) {
        return new Date((OCT_2026_EPOCH_SECONDS + dayOffset * 86400) * 1000);
    }

    private static List<X509Certificate> list(X509Certificate... certificates) {
        return List.of(certificates);
    }

    private record ChainCase(
            String name,
            List<X509Certificate> chain,
            List<X509Certificate> roots,
            List<X509Certificate> intermediates,
            String expectedMessage) {}

    private static ChainCase valid(
            String name,
            List<X509Certificate> chain,
            List<X509Certificate> roots,
            List<X509Certificate> intermediates) {
        return new ChainCase(name, chain, roots, intermediates, null);
    }

    private static ChainCase invalid(
            String name,
            List<X509Certificate> chain,
            List<X509Certificate> roots,
            List<X509Certificate> intermediates,
            String expectedMessage) {
        return new ChainCase(name, chain, roots, intermediates, expectedMessage);
    }

    static Stream<ChainCase> chainCases() {
        return Stream.concat(validCases(), invalidCases());
    }

    static Stream<ChainCase> validCases() {
        return Stream.of(
                // VALID: the chain reaches a trusted root
                valid("self-signed chain with self-signed root", list(root), list(root), list()),
                valid("leaf chain trusted as root", list(leaf), list(leaf), list()),
                valid("leaf chain bridged by intermediate", list(leaf), list(root), list(intermediate)),
                valid(
                        "leaf chain bridged despite unrelated intermediate",
                        list(leaf),
                        list(root),
                        list(intermediate, unrelated)),
                valid(
                        "leaf+intermediate chain with intermediate anchor",
                        list(leaf, intermediate),
                        list(root),
                        list(intermediate)),
                valid("leaf+intermediate chain with root anchor", list(leaf, intermediate), list(root), list()),
                valid(
                        "leaf+intermediate chain with intermediate as root",
                        list(leaf, intermediate),
                        list(intermediate),
                        list()),
                valid("full chain with root anchor", list(leaf, intermediate, root), list(root), list()),
                valid(
                        "full chain with root and intermediate anchors",
                        list(leaf, intermediate, root),
                        list(root),
                        list(intermediate)),
                valid("leaf chain with intermediate as root", list(leaf), list(intermediate), list()),
                valid("leaf chain with intermediate and root as roots", list(leaf), list(intermediate, root), list()),
                valid(
                        "leaf chain with root also listed as intermediate",
                        list(leaf),
                        list(root),
                        list(intermediate, root)),
                valid(
                        "chain with certificates after the trusted root",
                        list(leaf, intermediate, root),
                        list(intermediate),
                        list()));
    }

    static Stream<ChainCase> invalidCases() {
        return Stream.of(
                // INVALID: no trusted root
                invalid(
                        "self-signed chain with root only as intermediate",
                        list(root),
                        list(),
                        list(root),
                        "No trusted root certificates available for validation"),
                invalid(
                        "leaf chain with leaf only as intermediate",
                        list(leaf),
                        list(),
                        list(leaf),
                        "No trusted root certificates available for validation"),
                invalid(
                        "full chain with root only as intermediate",
                        list(leaf, intermediate, root),
                        list(),
                        list(root),
                        "No trusted root certificates available for validation"),
                invalid(
                        "full chain without any trust anchors",
                        list(leaf, intermediate, root),
                        list(),
                        list(),
                        "No trusted root certificates available for validation"),

                // INVALID: the chain does not reach the trusted root
                invalid(
                        "leaf chain with unrelated as root anchor",
                        list(leaf),
                        list(unrelated),
                        list(),
                        "Certificate chain validation failed"),
                invalid(
                        "leaf chain with root anchor but no intermediate",
                        list(leaf),
                        list(root),
                        list(),
                        "Certificate chain validation failed"),
                invalid(
                        "full chain with unrelated as root anchor",
                        list(leaf, intermediate, root),
                        list(unrelated),
                        list(),
                        "Certificate chain validation failed"),

                // INVALID: the presented chain is incoherent
                invalid(
                        "leaf chain with unrelated cert in the middle",
                        list(leaf, unrelated, intermediate),
                        list(intermediate),
                        list(),
                        "Certificate chain is not in order"),
                invalid(
                        "leaf chain with root cert in the middle",
                        list(leaf, root, intermediate),
                        list(root),
                        list(),
                        "Certificate chain is not in order"),
                invalid(
                        "leaf+root chain without the intermediate (non-contiguous)",
                        list(leaf, root),
                        list(root),
                        list(intermediate),
                        "Certificate chain is not in order"),
                invalid(
                        "leaf chain with same subject CA that does not sign it",
                        list(leaf, sameDnCa),
                        list(sameDnCa),
                        list(),
                        "Certificate chain signature validation failed"),
                invalid(
                        "chain with bogus root beyond the trusted root",
                        list(leaf, intermediate, bogusRoot),
                        list(intermediate),
                        list(),
                        "Certificate chain signature validation failed"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("chainCases")
    void shouldValidateOnlyWhenChainReachesTrustedRoot(ChainCase testCase) {
        pinTimeToOctober2026();

        if (testCase.expectedMessage() == null) {
            X509Certificate[] validated = assertDoesNotThrow(() ->
                    PKIXVerificationUtil.validateChain(testCase.chain(), testCase.roots(), testCase.intermediates()));
            assertArrayEquals(testCase.chain().toArray(new X509Certificate[0]), validated);
        } else {
            VerificationException error = assertThrows(
                    VerificationException.class,
                    () -> PKIXVerificationUtil.validateChain(
                            testCase.chain(), testCase.roots(), testCase.intermediates()));
            assertEquals(testCase.expectedMessage(), error.getMessage());
        }
    }

    private record ValidityCase(
            String name,
            Date pinnedAt,
            List<X509Certificate> chain,
            List<X509Certificate> roots,
            List<X509Certificate> intermediates,
            Class<? extends CertificateException> expectedCause) {}

    static Stream<ValidityCase> validityCases() {
        return Stream.of(
                // The presented certificate has already expired at the validation time.
                new ValidityCase(
                        "expired presented certificate",
                        new Date(leaf.getNotAfter().getTime() + 86400000L),
                        list(leaf, intermediate),
                        list(root),
                        list(),
                        CertificateExpiredException.class),
                // The presented certificate is not yet valid at the validation time.
                new ValidityCase(
                        "not-yet-valid presented certificate",
                        new Date(leaf.getNotBefore().getTime() - 86400000L),
                        list(leaf, intermediate),
                        list(root),
                        list(),
                        CertificateNotYetValidException.class),
                // The presented leaf is valid, but the intermediate bridged in from the
                // store (not presented) has already expired. The path builder rejects the
                // expired intermediate itself, so no specific cause is asserted here.
                new ValidityCase(
                        "expired bridged intermediate",
                        new Date(OCT_2026_EPOCH_SECONDS * 1000L),
                        list(leafUnderExpiredIntermediate),
                        list(validRootForIntermediate),
                        list(expiredIntermediate),
                        null));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("validityCases")
    void shouldRejectCertificatesOutsideTheirValidity(ValidityCase testCase) {
        pinTimeTo(testCase.pinnedAt());
        VerificationException error = assertThrows(
                VerificationException.class,
                () -> PKIXVerificationUtil.validateChain(testCase.chain(), testCase.roots(), testCase.intermediates()));
        assertEquals("Certificate chain validation failed", error.getMessage());
        if (testCase.expectedCause() != null) {
            assertInstanceOf(testCase.expectedCause(), error.getCause());
        }
    }

    private static List<X509Certificate> readTestChain() throws Exception {
        String resource = "/tokenstatus/de-pid-provider-test.pem";
        try (InputStream stream = PKIXVerificationUtilTest.class.getResourceAsStream(resource)) {
            if (stream == null) {
                throw new IllegalArgumentException("Resource not found: " + resource);
            }
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return new ArrayList<>(cf.generateCertificates(stream).stream()
                    .map(X509Certificate.class::cast)
                    .toList());
        }
    }

    private static RevocationFixture revocationFixture(String baseUrl, boolean revokeLeaf, boolean revokeIntermediate)
            throws Exception {
        KeyPair rootKey = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate rootCert = TestCryptoUtils.createSelfSignedCaCert(rootKey);
        KeyPair intermediateKey = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate intermediateCert = certificate(
                intermediateKey, rootKey, rootCert, "CN=Revocation Intermediate", true, baseUrl + "/root.crl");
        KeyPair leafKey = TestCryptoUtils.generateECKeyPair(TestCryptoUtils.ECCurves.SECP256R1);
        X509Certificate leafCert = certificate(
                leafKey, intermediateKey, intermediateCert, "CN=Revocation Leaf", false, baseUrl + "/intermediate.crl");
        return new RevocationFixture(
                rootCert,
                intermediateCert,
                leafCert,
                crl(rootCert, rootKey, revokeIntermediate ? intermediateCert.getSerialNumber() : null),
                crl(intermediateCert, intermediateKey, revokeLeaf ? leafCert.getSerialNumber() : null));
    }

    private static X509Certificate certificate(
            KeyPair keyPair, KeyPair issuerKey, X509Certificate issuer, String subject, boolean ca, String crlUrl)
            throws Exception {
        Date now = new Date(System.currentTimeMillis() - 60_000);
        var builder = new JcaX509v3CertificateBuilder(
                new X500Name(issuer.getSubjectX500Principal().getName()),
                BigInteger.valueOf(System.nanoTime()).abs(),
                now,
                new Date(now.getTime() + 86_400_000),
                new X500Name(subject),
                keyPair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new org.bouncycastle.asn1.x509.BasicConstraints(ca));
        builder.addExtension(
                Extension.keyUsage,
                true,
                new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        builder.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[] {
            new DistributionPoint(
                    new DistributionPointName(
                            new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, crlUrl))),
                    null,
                    null)
        }));
        var signer = new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.getPrivate());
        return new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    private static java.security.cert.X509CRL crl(X509Certificate issuer, KeyPair issuerKey, BigInteger revokedSerial)
            throws Exception {
        Date now = new Date(System.currentTimeMillis() - 60_000);
        X509v2CRLBuilder builder = new X509v2CRLBuilder(
                new X500Name(issuer.getSubjectX500Principal().getName()), now);
        builder.setNextUpdate(new Date(now.getTime() + 3_600_000));
        if (revokedSerial != null) {
            builder.addCRLEntry(revokedSerial, now, 1);
        }
        return new JcaX509CRLConverter()
                .getCRL(builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.getPrivate())));
    }

    private record RevocationFixture(
            X509Certificate root,
            X509Certificate intermediate,
            X509Certificate leaf,
            java.security.cert.X509CRL rootCrl,
            java.security.cert.X509CRL intermediateCrl) {}

    private static final class CrlTestServer implements AutoCloseable {
        private final HttpServer server;
        private final AtomicInteger requests;

        private CrlTestServer(AtomicInteger requests) throws Exception {
            this.requests = requests;
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.start();
        }

        String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        void serve(String path, byte[] body) {
            serve(path, body, 0);
        }

        void serve(String path, byte[] body, long delayMillis) {
            server.createContext(path, exchange -> {
                requests.incrementAndGet();
                if (delayMillis > 0) {
                    try {
                        Thread.sleep(delayMillis);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
