package io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp;

import static io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.authenticator.OID4VPAuthenticatorFactory.ACCESS_CERTIFICATE_CONFIG;
import static io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.authenticator.OID4VPAuthenticatorFactory.CREDENTIAL_TYPES_CONFIG_DEFAULT;
import static io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.authenticator.OID4VPAuthenticatorFactory.REGISTRATION_CERTIFICATE_CONFIG;
import static io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.AuthorizationRequestService.AUTH_REQ_JWT;
import static io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.VerifierDiscoveryService.SUPPORTED_ENC_ALGS;
import static io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.utils.OpenId4VpConstants.REGISTRATION_CERT_FORMAT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.dcql.DcqlQueryGeneratorTest;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.ClientMetadata;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.RequestObject;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.ResponseMode;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.ResponseObject;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.VerifierInfo;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.dto.AuthorizationContext;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.dto.AuthorizationContextStatus;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.dto.ProcessingError;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.utils.ECTestUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.utils.X509HashUtils;
import java.net.URI;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.util.List;
import java.util.Map;
import org.apache.http.HttpResponse;
import org.apache.http.HttpStatus;
import org.apache.http.client.entity.UrlEncodedFormEntity;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.message.BasicNameValuePair;
import org.jboss.resteasy.specimpl.ResteasyUriInfo;
import org.junit.jupiter.api.Test;
import org.keycloak.OAuth2Constants;
import org.keycloak.OAuthErrorException;
import org.keycloak.common.util.PemUtils;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.jose.jwe.JWEConstants;
import org.keycloak.jose.jwk.JSONWebKeySet;
import org.keycloak.jose.jwk.JWK;
import org.keycloak.jose.jwk.JWKParser;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;
import org.keycloak.util.JsonSerialization;
import org.keycloak.utils.MediaType;

/**
 * Testing compliance of the flow with requirements from the German wallet.
 * @see <a href="https://bmi.usercontent.opencode.de/eudi-wallet/wallet-development-documentation-public/latest/architecture-concept/flows/22-pid-presentation">PID Presentation</a>
 */
public class OID4VPUserAuthEndpointHAIPTest extends OID4VPBaseUserAuthEndpointTest {

    public static final String CUSTOM_URL_SCHEME = "haip-vp";

    // For some reasons, you can't have users across realms with the same ID
    public static final String TEST_USER_HAIP = "test-user-haip";

    @Override
    public String getActiveTestRealm() {
        return TEST_REALM_HAIP_NAME;
    }

    @Test
    public void shouldProduceValidAuthorizationRequests() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        String authRequest = authContext.getAuthorizationRequest();
        String signedReqJwt = resolveSignedRequestObject(authRequest, "wallet-nonce-haip", null);
        JWSInput jwsInput = new JWSInput(signedReqJwt);
        RequestObject requestObject = jwsInput.readJsonContent(RequestObject.class);
        HttpResponse requestUriResponse = resolveSignedRequestObjectResponse(authRequest);
        assertEquals(
                OID4VPUserAuthEndpoint.AUTH_REQ_JWT_MEDIA_TYPE,
                requestUriResponse.getEntity().getContentType().getValue());
        assertEquals(AUTH_REQ_JWT, jwsInput.getHeader().getType());

        // Must use configured custom URL scheme
        URI authRequestUri = new URI(authRequest);
        assertEquals(CUSTOM_URL_SCHEME, authRequestUri.getScheme());

        // Parse query parameters
        ResteasyUriInfo uriInfo = new ResteasyUriInfo(authRequestUri);
        String clientIdParam = uriInfo.getQueryParameters().getFirst("client_id");
        assertNotNull(clientIdParam, "client_id parameter should be present");
        assertEquals("post", uriInfo.getQueryParameters().getFirst("request_uri_method"));

        // Assert client ID uses x509_hash appropriately
        ObjectNode authConfig = getAuthConfig();
        String accessCertificate = authConfig.get(ACCESS_CERTIFICATE_CONFIG).asText();
        X509Certificate cert = PemUtils.decodeCertificate(accessCertificate);
        String expectedClientId = "x509_hash:" + X509HashUtils.computeX509Hash(cert);
        assertEquals(expectedClientId, clientIdParam, "Client ID should use x509_hash prefix");

        // Client Identifier Prefix is conveyed through client_id.
        assertEquals(expectedClientId, requestObject.getClientId());
        assertEquals(expectedClientId, requestObject.getIssuer());
        ObjectNode requestPayload = JsonSerialization.readValue(jwsInput.getContent(), ObjectNode.class);
        assertFalse(requestPayload.has("client_id_scheme"), "Signed request object must not contain client_id_scheme");

        // Request object must use configured response mode
        assertEquals(ResponseMode.DIRECT_POST_JWT, requestObject.getResponseMode());
        assertEquals("wallet-nonce-haip", requestObject.getWalletNonce());
        assertEquals(getVerifierClientId(), new URI(requestObject.getResponseUri()).getHost());

        // Assert: Ensure the request object contains a DCQL query
        DcqlQueryGeneratorTest.assertDcqlQuery(
                requestObject.getDcqlQuery(), List.of(CREDENTIAL_TYPES_CONFIG_DEFAULT), List.of(JsonWebToken.SUBJECT));

        // Signed request object must embed access certificate in X5C header
        assertTrue(accessCertificate.startsWith("MIIDITCCAgmgAwIBAgIUcQyt0bvRf7/e4/Gtfw0OHRIBJfU"));
        assertEquals(List.of(accessCertificate), jwsInput.getHeader().getX5c());

        // Request object must advertise registration certificate
        List<VerifierInfo> verifierInfo = requestObject.getVerifierInfo();
        assertEquals(1, verifierInfo.size());
        assertEquals(REGISTRATION_CERT_FORMAT, verifierInfo.getFirst().getFormat());
        assertEquals(
                authConfig.get(REGISTRATION_CERTIFICATE_CONFIG).asText(),
                verifierInfo.getFirst().getData());
        assertNull(
                verifierInfo.getFirst().getCredentialIds(),
                "registration certificate verifier_info must not carry credential_ids");

        // Request object must advertise an ephemeral key for response encryption
        ClientMetadata clientMetadata = requestObject.getClientMetadata();
        JSONWebKeySet jwks = clientMetadata.getJwks();
        assertEquals(1, jwks.getKeys().length);
        JWK jwk = jwks.getKeys()[0];
        assertNotNull(jwk.getKeyId(), "A key ID is mandatory");
        assertEquals(KeyType.EC, jwk.getKeyType());
        assertEquals(KeyUse.ENC.getSpecName(), jwk.getPublicKeyUse());
        assertEquals(JWEConstants.ECDH_ES, jwk.getAlgorithm());
        assertNull(jwk.getOtherClaims().get(ECTestUtils.JWK_SECRET_D_FIELD));

        // Request object must explicitly advertise support encryption algs
        assertEquals(SUPPORTED_ENC_ALGS, clientMetadata.getEncryptedResponseEncValuesSupported());
    }

    @Test
    public void shouldAuthenticateSuccessfully() throws Exception {
        // Request a valid SD-JWT credential from Keycloak to use for authentication
        String sdJwt = sdJwtVPTestUtils.requestSdJwtCredential(CREDENTIAL_TYPES_CONFIG_DEFAULT, TEST_USER_HAIP);

        // Proceed to authentication
        var opts = TestOpts.getDefault().setTestUser(TEST_USER_HAIP);
        testSuccessfulAuthentication(sdJwt, opts);
    }

    @Test
    public void shouldRejectUnencryptedResponses() throws Exception {
        // Retrieve an authorization request
        AuthorizationContext authContext = requestAuthorizationRequest();
        RequestObject requestObject = resolveRequestObject(authContext.getAuthorizationRequest());

        // Prepare and send an OpenID4VP response without encryption
        String vpToken = "sd-jwt-vp-token";
        var opts = TestOpts.getDefault().setShouldForceUnencryptedResponse(true);
        HttpResponse response = sendAuthorizationResponseWithVPToken(vpToken, requestObject, opts);
        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());

        // Assert error response
        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals(OAuthErrorException.INVALID_REQUEST, errorRep.getError());
        assertTrue(errorRep.getErrorDescription().contains("Authorization context expects encrypted response"));
    }

    @Test
    public void shouldRejectGetForPostRequestUriMethod() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        HttpResponse response = resolveSignedRequestObjectWithGetResponse(authContext.getAuthorizationRequest());
        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());

        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals("invalid_request_uri_method", errorRep.getError());
        assertTrue(errorRep.getErrorDescription().contains("This request_uri requires HTTP POST"));
    }

    @Test
    public void shouldRejectInvalidWalletMetadataFromRequestUriPost() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        String walletMetadata = "[]";

        HttpResponse response = resolveSignedRequestObjectResponse(
                authContext.getAuthorizationRequest(),
                "wallet-nonce",
                walletMetadata,
                OID4VPUserAuthEndpoint.AUTH_REQ_JWT_MEDIA_TYPE);

        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());
        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals(OAuthErrorException.INVALID_REQUEST, errorRep.getError());
        assertTrue(errorRep.getErrorDescription().contains("wallet_metadata is invalid"));
    }

    @Test
    public void shouldRejectRequestUriPostWithoutRequiredAcceptHeader() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        String authRequest = authContext.getAuthorizationRequest();

        String invalidAccept = MediaType.APPLICATION_JSON;
        HttpResponse response = resolveSignedRequestObjectResponse(authRequest, "nonce", null, invalidAccept);
        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());

        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals(OAuthErrorException.INVALID_REQUEST, errorRep.getError());
        assertTrue(errorRep.getErrorDescription().contains("Request URI POST must include Accept"));
    }

    @Test
    public void shouldAcceptUnencryptedWalletError_WhenEncryptedResponseIsExpected() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        RequestObject requestObject = resolveRequestObject(authContext.getAuthorizationRequest());
        String walletError = OAuthErrorException.ACCESS_DENIED;
        String errorDescription = "wallet canceled presentation";

        HttpResponse response =
                sendAuthorizationErrorResponse(requestObject, walletError, errorDescription, requestObject.getState());
        assertEquals(HttpStatus.SC_OK, response.getStatusLine().getStatusCode());

        HttpResponse statusResponse = fetchAuthenticationStatus(authContext.getTransactionId());
        AuthorizationContext status = parseAuthorizationContext(statusResponse);
        assertEquals(AuthorizationContextStatus.ERROR, status.getStatus());
        assertEquals(ProcessingError.WALLET_ERROR, status.getError());
        assertEquals(walletError + ": " + errorDescription, status.getErrorDescription());
    }

    @Test
    public void shouldAcceptEncryptedWalletError() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        RequestObject requestObject = resolveRequestObject(authContext.getAuthorizationRequest());
        String walletError = OAuthErrorException.ACCESS_DENIED;
        String errorDescription = "wallet canceled presentation";

        HttpResponse response = sendEncryptedAuthorizationErrorResponse(
                requestObject, walletError, errorDescription, requestObject.getState());
        assertEquals(HttpStatus.SC_OK, response.getStatusLine().getStatusCode());

        HttpResponse statusResponse = fetchAuthenticationStatus(authContext.getTransactionId());
        AuthorizationContext status = parseAuthorizationContext(statusResponse);
        assertEquals(AuthorizationContextStatus.ERROR, status.getStatus());
        assertEquals(ProcessingError.WALLET_ERROR, status.getError());
        assertEquals(walletError + ": " + errorDescription, status.getErrorDescription());
    }

    @Test
    public void shouldRejectEncryptedWalletErrorResponseWithMismatchingState() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        RequestObject requestObject = resolveRequestObject(authContext.getAuthorizationRequest());

        HttpResponse response = sendEncryptedAuthorizationErrorResponse(
                requestObject, OAuthErrorException.ACCESS_DENIED, "End-User denied consent", "wrong-state");
        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());

        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals(OAuthErrorException.INVALID_REQUEST, errorRep.getError());
        assertTrue(errorRep.getErrorDescription().contains("State param must match requestId"));

        HttpResponse statusResponse = fetchAuthenticationStatus(authContext.getTransactionId());
        AuthorizationContext statusPayload = parseAuthorizationContext(statusResponse);
        assertEquals(AuthorizationContextStatus.ERROR, statusPayload.getStatus());
        assertEquals(ProcessingError.INVALID_AUTHORIZATION_RESPONSE, statusPayload.getError());
        assertNull(statusPayload.getAuthorizationCode());
    }

    @Test
    public void shouldRejectEncryptedWalletErrorResponseWithVpToken() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        RequestObject requestObject = resolveRequestObject(authContext.getAuthorizationRequest());
        Map<String, Object> responsePayload = Map.of(
                OAuth2Constants.ERROR,
                OAuthErrorException.ACCESS_DENIED,
                ResponseObject.VP_TOKEN_KEY,
                Map.of("credential", List.of("vp-token")));

        HttpResponse response = sendEncryptedAuthorizationResponse(requestObject, responsePayload);
        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());

        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals(OAuthErrorException.INVALID_REQUEST, errorRep.getError());
        assertEquals("Wallet error response must not include VP response parameters", errorRep.getErrorDescription());

        HttpResponse statusResponse = fetchAuthenticationStatus(authContext.getTransactionId());
        AuthorizationContext statusPayload = parseAuthorizationContext(statusResponse);
        assertEquals(AuthorizationContextStatus.ERROR, statusPayload.getStatus());
        assertEquals(ProcessingError.INVALID_AUTHORIZATION_RESPONSE, statusPayload.getError());
        assertNull(statusPayload.getAuthorizationCode());
    }

    @Test
    public void shouldRejectNonTextualEncryptedWalletErrorFields() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        RequestObject requestObject = resolveRequestObject(authContext.getAuthorizationRequest());
        Map<String, Object> responsePayload = Map.of(OAuth2Constants.ERROR, 123);

        HttpResponse response = sendEncryptedAuthorizationResponse(requestObject, responsePayload);
        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());

        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals(OAuthErrorException.INVALID_REQUEST, errorRep.getError());
        assertTrue(errorRep.getErrorDescription().contains("Field 'error' must be a JSON string"));
    }

    @Test
    public void shouldRejectEncryptedResponse_WithUnsupportedAlg() throws Exception {
        assertEncryptedJweRejected(
                JWEConstants.ECDH_ES_A128KW, JWEConstants.A128GCM, null, "Unsupported JWE key management algorithm");
    }

    @Test
    public void shouldRejectEncryptedResponse_WithUnsupportedEnc() throws Exception {
        assertEncryptedJweRejected(
                JWEConstants.ECDH_ES, JWEConstants.A192GCM, null, "Unsupported JWE content encryption algorithm");
    }

    @Test
    public void shouldRejectEncryptedResponse_WithInvalidKid() throws Exception {
        assertEncryptedJweRejected(
                JWEConstants.ECDH_ES,
                JWEConstants.A128GCM,
                "invalid-kid",
                "does not match the encryption key advertised");
    }

    @Test
    public void shouldRejectEncryptedResponse_MalformedJwe() throws Exception {
        AuthorizationContext authContext = requestAuthorizationRequest();
        RequestObject requestObject = resolveRequestObject(authContext.getAuthorizationRequest());

        HttpPost httpPost = new HttpPost(requestObject.getResponseUri());
        httpPost.setEntity(new UrlEncodedFormEntity(List.of(new BasicNameValuePair("response", "malformed"))));
        HttpResponse response = httpClient.execute(httpPost);
        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());

        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals(OAuthErrorException.INVALID_REQUEST, errorRep.getError());
        assertTrue(errorRep.getErrorDescription().contains("Encrypted response is not a compact JWE"));
    }

    private void assertEncryptedJweRejected(String alg, String enc, String overrideKid, String expectedMessage)
            throws Exception {
        // Retrieve an authorization request
        AuthorizationContext authContext = requestAuthorizationRequest();
        RequestObject requestObject = resolveRequestObject(authContext.getAuthorizationRequest());

        // Build minimal encrypted response payload
        var dcql = requestObject.getDcqlQuery();
        String credentialId = dcql.getCredentials().getFirst().getId();
        var vpTokenMap = Map.of(credentialId, List.of("sd-jwt-vp-token"));
        String payload = JsonSerialization.writeValueAsString(Map.of(ResponseObject.VP_TOKEN_KEY, vpTokenMap));

        // Encrypt with requested variations
        JWK encJwk = requestObject.getClientMetadata().getJwks().getKeys()[0];
        var encKey = (ECPublicKey) JWKParser.create(encJwk).toPublicKey();
        String kid = overrideKid == null ? encJwk.getKeyId() : overrideKid;
        String encrypted = ECTestUtils.encryptMessage(payload, encKey, alg, enc, kid);

        // Send OpenID4VP response
        HttpPost httpPost = new HttpPost(requestObject.getResponseUri());
        httpPost.setEntity(new UrlEncodedFormEntity(List.of(new BasicNameValuePair("response", encrypted))));
        HttpResponse response = httpClient.execute(httpPost);
        assertEquals(HttpStatus.SC_BAD_REQUEST, response.getStatusLine().getStatusCode());

        OAuth2ErrorRepresentation errorRep = parseErrorResponse(response);
        assertEquals(OAuthErrorException.INVALID_REQUEST, errorRep.getError());
        assertTrue(errorRep.getErrorDescription().contains(expectedMessage));
    }

    private ObjectNode getAuthConfig() {
        ObjectNode json = getTestResourceJson("/realms/test-realm-haip.json");
        ArrayNode config = (ArrayNode) json.get("authenticatorConfig");
        return (ObjectNode) config.get(0).get("config");
    }
}
