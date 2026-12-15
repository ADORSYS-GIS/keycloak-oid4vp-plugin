package io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp;

import static org.keycloak.common.util.UriUtils.checkUrl;

import com.apicatalog.jsonld.StringUtils;
import com.fasterxml.jackson.databind.JsonNode;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.config.VerifierConfig;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.dcql.DcqlCredentialCapabilities;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.PresentationDuringIssuanceSession;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.RequestUriMethod;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.ResponseObject;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.dto.AuthorizationContext;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.dto.AuthorizationContextStatus;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.dto.ProcessingError;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.model.dto.ResponseToWallet;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.profile.AuthenticationProfile;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.AuthenticationSessionStore;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.AuthorizationRequestService;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.AuthorizationRequestService.CodeChallengeDetails;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.AuthorizationResponseService;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.service.CorsService;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.utils.JsonNodeUtils;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oid4vp.utils.ResponseStateValidator;
import io.github.adorsysgis.keycloak.protocol.oid4vc.oidc.freemarker.OID4VPUserAuthBean.OIDCAuthSession;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.OPTIONS;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Objects;
import org.jboss.logging.Logger;
import org.keycloak.OAuth2Constants;
import org.keycloak.OAuthErrorException;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.cluster.ClusterProvider;
import org.keycloak.cluster.ExecutionResult;
import org.keycloak.common.util.KeycloakUriBuilder;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.utils.SessionExpiration;
import org.keycloak.protocol.oidc.utils.PkceUtils;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;
import org.keycloak.services.ErrorPage;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.JsonSerialization;
import org.keycloak.utils.StringUtil;

/**
 * Endpoint class for user authentication over
 * <a href=
 * "https://openid.net/specs/openid-4-verifiable-presentations-1_0.html">
 * OpenID4VP
 * </a>.
 *
 * @author <a href="mailto:Ingrid.Kamga@adorsys.com">Ingrid Kamga</a>
 */
public class OID4VPUserAuthEndpoint extends OID4VPUserAuthEndpointBase implements RealmResourceProvider {

    private static final Logger logger = Logger.getLogger(OID4VPUserAuthEndpoint.class);
    public static final String REQUEST_JWT_PATH = "/request.jwt";
    public static final String RESPONSE_URI_PATH = "/response";
    public static final String CALLBACK_URI_PATH = "/callback";
    public static final String AUTH_STATUS_PATH = "/status/{transactionId}";
    public static final String AUTH_CODE_PATH = "/code";
    public static final String AUTH_REQ_JWT_MEDIA_TYPE = "application/oauth-authz-req+jwt";
    public static final String PROFILE_ID_PARAM = "profile_id";
    private static final String AUTH_RESPONSE_CLAIM_TASK_PREFIX = "oid4vp-auth-response-claim:";

    private final AuthorizationRequestService authorizationRequestService;
    private final AuthorizationResponseService authorizationResponseService;

    public OID4VPUserAuthEndpoint(KeycloakSession session, EventBuilder event) {
        super(session, event);
        var dcqlCapabilities = DcqlCredentialCapabilities.createDefault();
        this.authorizationRequestService = new AuthorizationRequestService(session, dcqlCapabilities);
        this.authorizationResponseService = new AuthorizationResponseService(session, dcqlCapabilities);
    }

    @OPTIONS
    @Path("{any:.*}")
    public Response preflight() {
        return CorsService.openPreflight().add(Response.ok());
    }

    /**
     * Generates an OpenID4VP authentication request for user authentication.
     */
    @GET
    @Path("/request")
    @Produces(MediaType.APPLICATION_JSON)
    public Response getAuthenticationRequest(
            @QueryParam(OAuth2Constants.CLIENT_ID) String clientId,
            @QueryParam(PROFILE_ID_PARAM) String profileId,
            @QueryParam(OAuth2Constants.CODE_CHALLENGE) String codeChallenge,
            @QueryParam(OAuth2Constants.CODE_CHALLENGE_METHOD) String codeChallengeMethod) {
        logger.debug("Initiating user authentication over OpenID4VP...");

        try {
            checkClient(clientId);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(
                    errorResponse(
                            Response.Status.BAD_REQUEST,
                            OAuthErrorException.INVALID_CLIENT,
                            "Cannot proceed with provided client ID"),
                    e);
        }

        AuthorizationContext authContext;
        try {
            var pkceDetails = new CodeChallengeDetails(codeChallenge, codeChallengeMethod);
            authContext = startAuthentication(clientId, profileId, null, pkceDetails, null);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(
                    errorResponse(
                            Response.Status.BAD_REQUEST,
                            OAuthErrorException.INVALID_REQUEST,
                            "Invalid request parameters"),
                    e);
        }

        AuthenticationSessionModel authSession = recoverAuthenticationSession(authContext.getTransactionId());
        return CorsService.forWebOrigins(authSession).add(Response.ok(authContext));
    }

    /**
     * Dereferences request URIs into signed request objects.
     */
    @GET
    @Path(REQUEST_JWT_PATH + "/{requestId}")
    @Produces(AUTH_REQ_JWT_MEDIA_TYPE)
    public Response getSignedRequestObject(@PathParam("requestId") String requestId) {
        logger.debug("Resolving request URI to signed request object...");
        AuthorizationContext authorizationContext = recoverAuthorizationContextByRequestId(requestId);
        if (RequestUriMethod.POST.equals(authorizationContext.getRequestUriMethod())) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST, "invalid_request_uri_method", "This request_uri requires HTTP POST"));
        }
        AuthenticationSessionModel authSession = recoverAuthenticationSession(requestId);
        markRequestRetrieved(authorizationContext, authSession);
        String requestObjectJwt = authorizationContext.getRequestObjectJwt();
        return CorsService.open().add(Response.ok(requestObjectJwt, AUTH_REQ_JWT_MEDIA_TYPE));
    }

    /**
     * Dereferences request URIs into signed request objects using
     * request_uri_method=post.
     */
    @POST
    @Path(REQUEST_JWT_PATH + "/{requestId}")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(AUTH_REQ_JWT_MEDIA_TYPE)
    public Response postSignedRequestObject(
            @PathParam("requestId") String requestId,
            @FormParam("wallet_nonce") String walletNonce,
            @FormParam("wallet_metadata") String walletMetadata) {
        logger.debug("Resolving request URI to signed request object via POST...");
        validateRequestUriPostHeaders();
        validateRequestUriPostScheme();
        AuthorizationContext authorizationContext = recoverAuthorizationContextByRequestId(requestId);
        if (!RequestUriMethod.POST.equals(authorizationContext.getRequestUriMethod())) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    "invalid_request_uri_method",
                    "This request_uri does not accept HTTP POST"));
        }

        JsonNode parsedWalletMetadata = null;
        if (StringUtil.isNotBlank(walletMetadata)) {
            try {
                parsedWalletMetadata = JsonSerialization.mapper.readTree(walletMetadata);
                if (!parsedWalletMetadata.isObject()) {
                    throw new IllegalArgumentException("wallet_metadata must be a JSON object");
                }
            } catch (IOException | IllegalArgumentException e) {
                throw new BadRequestException(
                        errorResponse(
                                Response.Status.BAD_REQUEST,
                                OAuthErrorException.INVALID_REQUEST,
                                "wallet_metadata is invalid"),
                        e);
            }
        }

        VerifierConfig config = VerifierConfig.resolve(session, getOid4vpAuthenticatorConfig());
        AuthenticationSessionModel authSession = recoverAuthenticationSession(requestId);

        authorizationContext = authorizationRequestService.finalizeAuthorizationRequest(
                config, authSession, authorizationContext, walletNonce, parsedWalletMetadata);
        markRequestRetrieved(authorizationContext, authSession);

        return CorsService.open().add(Response.ok(authorizationContext.getRequestObjectJwt(), AUTH_REQ_JWT_MEDIA_TYPE));
    }

    /**
     * Marks the authorization context as in progress once the wallet retrieves the request object.
     * No-op if the context is already past {@link AuthorizationContextStatus#PENDING}.
     */
    private void markRequestRetrieved(
            AuthorizationContext authorizationContext, AuthenticationSessionModel authSession) {
        if (!AuthorizationContextStatus.PENDING.equals(authorizationContext.getStatus())) {
            return;
        }
        authorizationContext.setStatus(AuthorizationContextStatus.IN_PROGRESS);
        new AuthenticationSessionStore(authSession).storeAuthorizationContext(authorizationContext);
    }

    private void validateRequestUriPostHeaders() {
        HttpHeaders headers = session.getContext().getHttpRequest().getHttpHeaders();
        String accept = headers.getHeaderString(HttpHeaders.ACCEPT);
        if (StringUtil.isBlank(accept) || !accept.contains(AUTH_REQ_JWT_MEDIA_TYPE)) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    OAuthErrorException.INVALID_REQUEST,
                    "Request URI POST must include Accept: " + AUTH_REQ_JWT_MEDIA_TYPE));
        }
    }

    private void validateRequestUriPostScheme() {
        URI requestUri = session.getContext().getUri().getRequestUri();
        try {
            checkUrl(session.getContext().getRealm().getSslRequired(), requestUri.toString(), "request_uri");
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    OAuthErrorException.INVALID_REQUEST,
                    "Request URI POST must use https"));
        }
    }

    /**
     * Processes authentication responses from the wallet toward user
     * authentication.
     */
    @POST
    @Path(RESPONSE_URI_PATH + "/{requestId}")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    public Response processAuthorizationResponse(
            @PathParam("requestId") String requestId,
            @FormParam("response") String encryptedResponse,
            @FormParam(OAuth2Constants.ERROR) String error,
            @FormParam(OAuth2Constants.ERROR_DESCRIPTION) String errorDescription,
            @FormParam(ResponseObject.VP_TOKEN_KEY) String vpToken,
            @FormParam(ResponseObject.STATE_KEY) String state) {
        logger.debug("Processing authorization response for user authentication...");

        // Recover the auth session and context given the request ID param
        AuthorizationContext authorizationContext = recoverAuthorizationContextByRequestId(requestId);
        AuthenticationSessionModel authSession = recoverAuthenticationSession(requestId);

        processAuthorizationResponse(
                authorizationContext,
                authSession,
                requestId,
                encryptedResponse,
                error,
                errorDescription,
                vpToken,
                state);

        return walletResponse(authorizationContext);
    }

    /**
     * Submits an OpenID4VP Authorization Response over the OID4VCI interactive authorization
     * (ia_post) flow, where the wallet posts the response back to the Authorization Challenge
     * Endpoint keyed by {@code transaction_id} instead of the per-request response route.
     *
     * @return the issued authorization code on success
     */
    public String submitInteractiveAuthorizationResponse(
            String transactionId,
            String encryptedResponse,
            String error,
            String errorDescription,
            String vpToken,
            String state) {
        logger.debug("Processing interactive authorization response for presentation during issuance...");

        AuthenticationSessionModel authSession = recoverAuthenticationSession(transactionId);
        AuthorizationContext authorizationContext =
                new AuthenticationSessionStore(authSession).getAuthorizationContextByTransactionId(transactionId);

        OAuth2ErrorRepresentation walletError = processAuthorizationResponse(
                authorizationContext,
                authSession,
                authorizationContext.getRequestId(),
                encryptedResponse,
                error,
                errorDescription,
                vpToken,
                state);

        // processAuthorizationResponse mutates authorizationContext in-place. A wallet-submitted
        // OpenID4VP error sets the ERROR status here (persistWalletErrorResponse); a successful
        // presentation sets SUCCESS. A failed VP verification instead propagates a 401 from the auth
        // processor and never reaches this point, so if we are here getStatus() already reflects the
        // terminal outcome without re-fetching from the session store.
        // OID4VCI §6.2.1.1/§6.2.2: a wallet-submitted OpenID4VP error response must surface as an
        // Authorization Challenge Error Response, not as an empty successful response without a code.
        if (AuthorizationContextStatus.ERROR.equals(authorizationContext.getStatus())) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    walletError != null ? walletError.getError() : OAuthErrorException.INVALID_REQUEST,
                    authorizationContext.getErrorDescription()));
        }

        return authorizationContext.getAuthorizationCode();
    }

    /**
     * Shared OpenID4VP Authorization Response processing for both the per-request response route
     * and the interactive (ia_post) challenge route.
     */
    private OAuth2ErrorRepresentation processAuthorizationResponse(
            AuthorizationContext authorizationContext,
            AuthenticationSessionModel authSession,
            String requestId,
            String encryptedResponse,
            String error,
            String errorDescription,
            String vpToken,
            String state) {
        claimAuthorizationContext(authorizationContext, authSession, requestId);

        try {
            return processClaimedAuthorizationResponse(
                    authorizationContext,
                    authSession,
                    requestId,
                    encryptedResponse,
                    error,
                    errorDescription,
                    vpToken,
                    state);
        } catch (BadRequestException e) {
            failClaimedAuthorizationContext(authorizationContext, authSession);
            throw e;
        }
    }

    private OAuth2ErrorRepresentation processClaimedAuthorizationResponse(
            AuthorizationContext authorizationContext,
            AuthenticationSessionModel authSession,
            String requestId,
            String encryptedResponse,
            String error,
            String errorDescription,
            String vpToken,
            String state) {
        OAuth2ErrorRepresentation walletError = toWalletErrorResponse(error, errorDescription);
        if (walletError != null) {
            processWalletErrorResponse(
                    authorizationContext,
                    authSession,
                    requestId,
                    walletError,
                    state,
                    StringUtil.isNotBlank(encryptedResponse) || StringUtil.isNotBlank(vpToken));
            return walletError;
        }

        // Validate that response is encrypted if required
        String ephemeralKey = authorizationContext.getEphemeralKey();
        boolean expectsEncrypted = StringUtils.isNotBlank(ephemeralKey);
        boolean hasEncrypted = StringUtils.isNotBlank(encryptedResponse);

        if (expectsEncrypted != hasEncrypted) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    OAuthErrorException.INVALID_REQUEST,
                    String.format(
                            "Authorization context expects %s response",
                            StringUtils.isBlank(encryptedResponse) ? "encrypted" : "unencrypted")));
        }

        // Decrypt before deciding whether the response is a successful VP response or an OAuth error response.
        ResponseObject responseObject;
        try {
            if (hasEncrypted) {
                JsonNode decryptedPayload = decryptResponse(encryptedResponse, ephemeralKey, authorizationContext);
                OAuth2ErrorRepresentation decryptedError = toWalletErrorResponse(decryptedPayload);
                if (decryptedError != null) {
                    processWalletErrorResponse(
                            authorizationContext,
                            authSession,
                            requestId,
                            decryptedError,
                            JsonNodeUtils.textOrNull(decryptedPayload, ResponseObject.STATE_KEY),
                            decryptedPayload.hasNonNull(ResponseObject.VP_TOKEN_KEY) || StringUtil.isNotBlank(vpToken));
                    return decryptedError;
                }

                responseObject = JsonSerialization.mapper.treeToValue(decryptedPayload, ResponseObject.class);
            } else {
                responseObject = new ResponseObject(vpToken, state);
            }

            validateResponseState(responseObject.getState(), authorizationContext, requestId);
        } catch (IllegalArgumentException | IOException e) {
            throw new BadRequestException(
                    errorResponse(
                            Response.Status.BAD_REQUEST,
                            OAuthErrorException.INVALID_REQUEST,
                            String.format("Unparseable response params (%s)", e.getMessage())),
                    e);
        }

        // Call delegate service to process the authorization response
        AuthenticationProcessor authProcessor = getAuthenticationProcessor();
        AuthenticatorConfigModel authConfig = getOid4vpAuthenticatorConfig();
        VerifierConfig config = VerifierConfig.resolve(session, authConfig);
        AuthenticationProfile profile = config.getProfileConfig().getProfile(authorizationContext.getProfileId());

        authorizationResponseService.processAuthorizationResponse(
                responseObject, authorizationContext, authSession, authProcessor, profile);
        return null;
    }

    private void failClaimedAuthorizationContext(
            AuthorizationContext authorizationContext, AuthenticationSessionModel authSession) {
        if (AuthorizationContextStatus.PROCESSING.equals(authorizationContext.getStatus())) {
            authorizationContext
                    .setStatus(AuthorizationContextStatus.ERROR)
                    .setError(ProcessingError.INVALID_AUTHORIZATION_RESPONSE)
                    .setErrorDescription("Authorization response could not be processed");
            new AuthenticationSessionStore(authSession).storeAuthorizationContext(authorizationContext);
        }
    }

    private void claimAuthorizationContext(
            AuthorizationContext authorizationContext, AuthenticationSessionModel authSession, String requestId) {
        ClusterProvider clusterProvider = session.getProvider(ClusterProvider.class);
        AuthenticationSessionStore store = new AuthenticationSessionStore(authSession);
        String taskKey = AUTH_RESPONSE_CLAIM_TASK_PREFIX + realm.getId() + ":" + requestId;

        ExecutionResult<Boolean> claimResult =
                clusterProvider.executeIfNotExecuted(taskKey, SessionExpiration.getAuthSessionLifespan(realm), () -> {
                    AuthorizationContext currentContext = store.getAuthorizationContextByRequestId(requestId);
                    AuthorizationContextStatus status = currentContext.getStatus();
                    // PENDING: wallet has not fetched the request yet.
                    // IN_PROGRESS: wallet retrieved the request object and may now respond.
                    if (!AuthorizationContextStatus.PENDING.equals(status)
                            && !AuthorizationContextStatus.IN_PROGRESS.equals(status)) {
                        return false;
                    }

                    currentContext.setStatus(AuthorizationContextStatus.PROCESSING);
                    store.storeAuthorizationContext(currentContext);
                    return true;
                });

        if (!claimResult.isExecuted()) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    ProcessingError.AUTH_CONTEXT_PROCESSING.getErrorString(),
                    "Authorization response is already being processed"));
        }

        if (!Boolean.TRUE.equals(claimResult.getResult())) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    ProcessingError.AUTH_CONTEXT_CLOSED.getErrorString(),
                    "Authorization context is already closed. Cannot process further responses"));
        }

        authorizationContext.setStatus(AuthorizationContextStatus.PROCESSING);
    }

    private OAuth2ErrorRepresentation toWalletErrorResponse(String error, String errorDescription) {
        return StringUtil.isNotBlank(error) ? new OAuth2ErrorRepresentation(error, errorDescription) : null;
    }

    private OAuth2ErrorRepresentation toWalletErrorResponse(JsonNode responsePayload) {
        return toWalletErrorResponse(
                JsonNodeUtils.textOrNull(responsePayload, OAuth2Constants.ERROR),
                JsonNodeUtils.textOrNull(responsePayload, OAuth2Constants.ERROR_DESCRIPTION));
    }

    private void processWalletErrorResponse(
            AuthorizationContext authorizationContext,
            AuthenticationSessionModel authSession,
            String requestId,
            OAuth2ErrorRepresentation walletError,
            String state,
            boolean includesVpResponseParameters) {
        if (includesVpResponseParameters) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    OAuthErrorException.INVALID_REQUEST,
                    "Wallet error response must not include VP response parameters"));
        }
        try {
            validateResponseState(state, authorizationContext, requestId);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(
                    errorResponse(
                            Response.Status.BAD_REQUEST,
                            OAuthErrorException.INVALID_REQUEST,
                            String.format("Unparseable response params (%s)", e.getMessage())),
                    e);
        }
        persistWalletErrorResponse(authorizationContext, authSession, walletError);
    }

    private void persistWalletErrorResponse(
            AuthorizationContext authorizationContext,
            AuthenticationSessionModel authSession,
            OAuth2ErrorRepresentation walletError) {
        String error = walletError.getError();
        String errorDescription = walletError.getErrorDescription();
        String walletErrorDetails =
                StringUtil.isNotBlank(errorDescription) ? String.format("%s: %s", error, errorDescription) : error;
        authorizationContext
                .setStatus(AuthorizationContextStatus.ERROR)
                .setError(ProcessingError.WALLET_ERROR)
                .setErrorDescription(walletErrorDetails);
        new AuthenticationSessionStore(authSession).storeAuthorizationContext(authorizationContext);
    }

    private Response walletResponse(AuthorizationContext authorizationContext) {
        String responseCode = authorizationContext.getResponseCode();
        String redirectUri = StringUtil.isNotBlank(responseCode)
                ? KeycloakUriBuilder.fromUri(openID4VPRootUrl)
                        .path(CALLBACK_URI_PATH)
                        .path(responseCode)
                        .build()
                        .toString()
                : null;
        ResponseToWallet response = new ResponseToWallet(redirectUri);
        return CorsService.open().add(Response.ok(response, MediaType.APPLICATION_JSON));
    }

    /**
     * Redirect callback to complete same-device, form authentication.
     */
    @GET
    @Path(CALLBACK_URI_PATH + "/{responseCode}")
    @Produces(MediaType.TEXT_HTML)
    public Response redirectCallback(@PathParam("responseCode") String responseCode) {
        logger.debug("Handling redirect callback for same-device authentication...");

        AuthenticationSessionModel authSession = null;
        AuthenticationSessionStore authStore;
        AuthorizationContext authContext;

        try {
            authSession = this.recoverAuthenticationSession(responseCode);
            authStore = new AuthenticationSessionStore(authSession);
            authContext = authStore.getAuthorizationContextByResponseCode(responseCode);
        } catch (IllegalArgumentException e) {
            String msg = "Authorization context not found for response code: " + responseCode;
            logger.error(msg, e);
            return ErrorPage.error(session, authSession, Response.Status.NOT_FOUND, msg);
        }

        // Check cookie-tracked session is consistent with this redirection attempt
        if (!matchesCookieTrackedAuthSession(
                authContext.getParentAuthSessionId(), Objects.requireNonNull(authContext.getLoginActionUrl()))) {
            String msg = "Authentication session does not match cookie-tracked session";
            logger.error(msg);
            return ErrorPage.error(session, authSession, Response.Status.BAD_REQUEST, msg);
        }

        // Invalidate current response code to prevent reuse.
        // The field is not voided for it is used as a marker of same-device flows.
        String newRandomResponseCode = AuthorizationRequestService.generateSessionBoundId(authSession);
        authContext.setResponseCode(newRandomResponseCode);
        authStore.storeAuthorizationContext(authContext);

        // Build redirect URI
        URI redirectUri = KeycloakUriBuilder.fromUri(authContext.getLoginActionUrl())
                .queryParam(OAuth2Constants.CODE, authContext.getAuthorizationCode())
                .build();

        // Return redirect response
        return Response.status(Response.Status.FOUND).location(redirectUri).build();
    }

    /**
     * Inquire the state of an authorization request context by its transaction ID.
     * In cross-device flows, the wallet should poll this endpoint.
     */
    @GET
    @Path(AUTH_STATUS_PATH)
    @Produces(MediaType.APPLICATION_JSON)
    public Response getAuthorizationContextState(@PathParam("transactionId") String transactionId) {
        logger.debug("Inquiring authorization context state by transaction ID...");
        AuthenticationSessionModel authSession;
        AuthorizationContext authorizationContext;

        try {
            authSession = this.recoverAuthenticationSession(transactionId);
            authorizationContext =
                    new AuthenticationSessionStore(authSession).getAuthorizationContextByTransactionId(transactionId);
        } catch (IllegalArgumentException e) {
            throw new NotFoundException(
                    errorResponse(
                            Response.Status.NOT_FOUND,
                            OAuthErrorException.INVALID_REQUEST,
                            "Authorization context not found for transaction ID: " + transactionId),
                    e);
        }

        AuthorizationContext reducedContext = new AuthorizationContext()
                .setStatus(authorizationContext.getStatus())
                .setError(authorizationContext.getError())
                .setErrorDescription(authorizationContext.getErrorDescription());

        return CorsService.forWebOrigins(authSession).add(Response.ok(reducedContext));
    }

    /**
     * Redeems an authorization code from a completed API authentication flow.
     */
    @POST
    @Path(AUTH_CODE_PATH)
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    public Response redeemAuthorizationCode(
            @FormParam("transaction_id") String transactionId,
            @FormParam(OAuth2Constants.CODE_VERIFIER) String codeVerifier) {
        logger.debug("Redeeming authorization code for completed authentication...");

        AuthenticationSessionModel authSession;
        AuthorizationContext authorizationContext;
        try {
            authSession = this.recoverAuthenticationSession(transactionId);
            authorizationContext =
                    new AuthenticationSessionStore(authSession).getAuthorizationContextByTransactionId(transactionId);
        } catch (IllegalArgumentException e) {
            throw new NotFoundException(
                    errorResponse(
                            Response.Status.NOT_FOUND,
                            OAuthErrorException.INVALID_REQUEST,
                            "Authorization context not found for transaction ID: " + transactionId),
                    e);
        }

        if (!AuthorizationContextStatus.SUCCESS.equals(authorizationContext.getStatus())) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    OAuthErrorException.INVALID_REQUEST,
                    "Authorization has not completed successfully"));
        }

        if (StringUtil.isBlank(authorizationContext.getCodeChallenge())
                || StringUtil.isBlank(authorizationContext.getCodeChallengeMethod())) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    OAuthErrorException.INVALID_REQUEST,
                    "Authorization code redemption is not configured for this flow"));
        }

        if (StringUtil.isBlank(codeVerifier)
                || !PkceUtils.validateCodeChallenge(
                        codeVerifier,
                        authorizationContext.getCodeChallenge(),
                        authorizationContext.getCodeChallengeMethod())) {
            throw new BadRequestException(errorResponse(
                    Response.Status.BAD_REQUEST,
                    OAuthErrorException.INVALID_GRANT,
                    "Authorization code verifier not valid"));
        }

        AuthorizationContext responseContext =
                new AuthorizationContext().setAuthorizationCode(authorizationContext.getAuthorizationCode());
        return CorsService.forWebOrigins(authSession).add(Response.ok(responseContext));
    }

    /**
     * Initializes OpenID4VP authentication and returns an authorization context. Pass a
     * {@link PresentationDuringIssuanceSession} to bind the authorization to credential issuance.
     */
    public AuthorizationContext startAuthentication(
            String clientId,
            String profileId,
            OIDCAuthSession oidcAuthSession,
            CodeChallengeDetails codeChallengeDetails,
            PresentationDuringIssuanceSession pdiSession) {
        logger.debug("Generating new authentication context...");

        if (oidcAuthSession == null || !oidcAuthSession.enableSameDeviceResponse()) {
            validateOwnershipBinding(codeChallengeDetails);
        }

        ClientModel client = checkClient(clientId);
        AuthenticationSessionModel authSession = createAuthSession(client);
        AuthenticatorConfigModel authConfig = getOid4vpAuthenticatorConfig();
        VerifierConfig config = VerifierConfig.resolve(session, authConfig);
        AuthenticationProfile profile = config.getProfileConfig().getProfile(profileId);

        // Call delegate service to create an authorization request
        AuthorizationContext authorizationContext = authorizationRequestService.createAuthorizationRequest(
                config, profile, authSession, oidcAuthSession, codeChallengeDetails, pdiSession);

        if (pdiSession != null && pdiSession.isInteractive()) {
            // OID4VCI interactive authorization (ia_post) flow. The signed request object is embedded inline.
            return new AuthorizationContext()
                    .setRequestObjectJwt(authorizationContext.getRequestObjectJwt())
                    .setTransactionId(authorizationContext.getTransactionId());
        }

        return new AuthorizationContext()
                .setAuthorizationRequest(authorizationContext.getAuthorizationRequest())
                .setTransactionId(authorizationContext.getTransactionId());
    }

    /**
     * Loads client model associated with the given client ID
     */
    public ClientModel checkClient(String clientId) {
        ClientModel client = realm.getClientByClientId(clientId);

        if (client == null) {
            throw new IllegalArgumentException("Client is unknown");
        }

        if (!client.isEnabled()) {
            throw new IllegalArgumentException("Client is disabled");
        }

        return client;
    }

    public List<AuthenticationProfile> getAuthenticationProfilesForClient(String clientId) {
        checkClient(clientId);
        AuthenticatorConfigModel authConfig = getOid4vpAuthenticatorConfig();
        VerifierConfig config = VerifierConfig.resolve(session, authConfig);
        return config.getProfileConfig().getProfilesForClient(clientId);
    }

    /**
     * Recovers the authorization context linked to a request ID.
     */
    private AuthorizationContext recoverAuthorizationContextByRequestId(String requestId) throws NotFoundException {
        try {
            var authSession = this.recoverAuthenticationSession(requestId);
            return new AuthenticationSessionStore(authSession).getAuthorizationContextByRequestId(requestId);
        } catch (IllegalArgumentException e) {
            throw new NotFoundException(
                    errorResponse(
                            Response.Status.NOT_FOUND,
                            OAuthErrorException.INVALID_REQUEST,
                            "Authorization context not found for request ID: " + requestId),
                    e);
        }
    }

    /**
     * Recovers the authentication session linked to a possibly extended ID.
     */
    private AuthenticationSessionModel recoverAuthenticationSession(String extAuthSessionId) {
        String authSessionId = pruneAuthSessionId(extAuthSessionId);
        AuthenticationSessionModel authSession = getAuthSession(authSessionId)
                .orElseThrow(() -> new IllegalArgumentException(
                        "No authentication session attached to session ID: " + extAuthSessionId));

        session.getContext().setAuthenticationSession(authSession);
        return authSession;
    }

    /**
     * Prepares an invalid request response with the given status and error
     * description.
     */
    private Response errorResponse(Response.Status status, String error, String errorDescription) {
        var errorResponse = new OAuth2ErrorRepresentation(error, errorDescription);
        return CorsService.open()
                .add(Response.status(status).entity(errorResponse).type(MediaType.APPLICATION_JSON));
    }

    private void validateResponseState(String state, AuthorizationContext authorizationContext, String requestId) {
        ResponseStateValidator.validate(
                state, authorizationContext.getRequestObject().getDcqlQuery(), requestId);
    }

    /**
     * Validates ownership binding by requiring code challenge parameters.
     */
    private void validateOwnershipBinding(CodeChallengeDetails codeChallengeDetails) {
        if (codeChallengeDetails == null
                || StringUtil.isBlank(codeChallengeDetails.codeChallenge())
                || StringUtil.isBlank(codeChallengeDetails.codeChallengeMethod())) {
            throw new IllegalArgumentException(
                    "Authorization requests must include both code_challenge and code_challenge_method");
        }

        if (!OAuth2Constants.PKCE_METHOD_S256.equals(codeChallengeDetails.codeChallengeMethod())) {
            throw new IllegalArgumentException("Only S256 code challenge method is supported");
        }
    }

    @Override
    public Object getResource() {
        return this;
    }

    @Override
    public void close() {}
}
