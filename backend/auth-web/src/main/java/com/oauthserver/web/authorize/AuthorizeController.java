package com.oauthserver.web.authorize;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.pipeline.AuthorizeRequestContext;
import com.oauthserver.pipeline.AuthorizeRequestHandler;
import com.oauthserver.web.security.AuthorizationBrowserBinding;
import com.oauthserver.web.view.RedirectResponses;
import com.oauthserver.web.view.SimplePage;
import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuthorizeController {

  private final AuthorizeRequestHandler pipeline;
  private final AuthorizationRequestService authorizationRequestService;
  private final String issuer;
  private final Duration bindingCookieTtl;

  @org.springframework.beans.factory.annotation.Autowired
  public AuthorizeController(
      AuthorizeRequestHandler pipeline,
      AuthorizationRequestService authorizationRequestService,
      @org.springframework.beans.factory.annotation.Qualifier("oauthIssuer") String issuer,
      @Value("${oauth.authorization-session-ttl}") Duration bindingCookieTtl) {
    this.pipeline = pipeline;
    this.authorizationRequestService = authorizationRequestService;
    this.issuer = issuer;
    this.bindingCookieTtl = bindingCookieTtl;
  }

  public AuthorizeController(
      AuthorizeRequestHandler pipeline, AuthorizationRequestService service, String issuer) {
    this(pipeline, service, issuer, Duration.ofMinutes(10));
  }

  public ResponseEntity<?> authorize(
      String clientId,
      String redirectUri,
      String responseType,
      String scope,
      String state,
      String challenge,
      String method,
      String nonce,
      String accept) {
    return authorize(
        clientId,
        redirectUri,
        responseType,
        scope,
        state,
        challenge,
        method,
        nonce,
        accept,
        null,
        null);
  }

  @RequestMapping(
      value = "/authorize",
      method = {RequestMethod.GET, RequestMethod.POST})
  public ResponseEntity<?> authorize(
      @RequestParam(value = "client_id", required = false) String clientId,
      @RequestParam(value = "redirect_uri", required = false) String redirectUri,
      @RequestParam(value = "response_type", required = false) String responseType,
      @RequestParam(value = "scope", required = false) String scope,
      @RequestParam(value = "state", required = false) String state,
      @RequestParam(value = "code_challenge", required = false) String codeChallenge,
      @RequestParam(value = "code_challenge_method", required = false) String codeChallengeMethod,
      @RequestParam(value = "nonce", required = false) String nonce,
      @RequestHeader(value = "Accept", required = false) String accept,
      @RequestParam(value = "prompt", required = false) String prompt,
      @RequestParam(value = "response_mode", required = false) String responseMode) {

    AuthorizeRequestContext context =
        new AuthorizeRequestContext(
            clientId,
            redirectUri,
            responseType,
            scope,
            state,
            codeChallenge,
            codeChallengeMethod,
            nonce);

    try {
      pipeline.handle(context);
      Set<String> prompts =
          prompt == null || prompt.isBlank()
              ? Set.of()
              : Set.copyOf(java.util.Arrays.asList(prompt.trim().split(" +")));
      if ((prompts.contains("none") && prompts.size() > 1)
          || !Set.of("none", "login", "consent", "select_account").containsAll(prompts)) {
        throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "Invalid prompt value", true);
      }
      if (responseMode != null && !"query".equals(responseMode)) {
        throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "Unsupported response_mode", true);
      }
      if (prompts.contains("none")) {
        return RedirectResponses.authorizationResponse(
            issuer, context.redirectUri(), "error", "login_required", "state", state);
      }
    } catch (OAuthException e) {
      if (!e.isRedirectable()) {
        return nonRedirectableError(e, accept);
      }
      Map<String, String> params = new LinkedHashMap<>();
      params.put("error", e.errorCode().wireValue());
      params.put("error_description", e.getMessage());

      if (context.state() != null) {
        params.put("state", context.state());
      }
      return RedirectResponses.authorizationResponse(issuer, context.redirectUri(), params);
    }

    String browserSecret = Hashes.randomToken();
    String sessionId =
        authorizationRequestService.startSession(
            context.clientId(),
            context.redirectUri(),
            context.requestedScope(),
            context.state(),
            context.codeChallenge(),
            context.codeChallengeMethod(),
            context.nonce(),
            Hashes.sha256Hex(browserSecret),
            prompt != null && java.util.Arrays.asList(prompt.split(" +")).contains("consent"));

    return ResponseEntity.status(HttpStatus.FOUND)
        .header(
            org.springframework.http.HttpHeaders.SET_COOKIE,
            AuthorizationBrowserBinding.cookie(sessionId, browserSecret, bindingCookieTtl))
        .location(URI.create("/login?session=" + sessionId))
        .build();
  }

  private ResponseEntity<?> nonRedirectableError(OAuthException e, String accept) {
    boolean wantsJson = accept != null && accept.contains(MediaType.APPLICATION_JSON_VALUE);
    if (wantsJson) {
      Map<String, String> body = new LinkedHashMap<>();
      body.put("error", e.errorCode().wireValue());
      body.put("error_description", e.getMessage());
      return ResponseEntity.badRequest().body(body);
    }
    return SimplePage.error(
        HttpStatus.BAD_REQUEST, "Authorization error", "Cannot continue sign-in", e.getMessage());
  }
}
