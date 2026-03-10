package com.oauthserver.web.authorize;

import com.oauthserver.core.model.PushedAuthorizationRequest;
import com.oauthserver.flows.authorize.PushedAuthorizationRequestService;
import com.oauthserver.pipeline.AuthorizePipelineFactory;
import com.oauthserver.pipeline.AuthorizeRequestContext;
import com.oauthserver.pipeline.AuthorizeRequestHandler;
import com.oauthserver.web.security.ClientCredentials;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * RFC 9126 §2 — {@code POST /par}.
 * <p>
 * The pushed parameters are run through the SAME validation chain {@code /authorize} uses, so a
 * request that PAR accepts is one {@code /authorize} will accept. Reusing the chain rather than
 * re-implementing the checks here is the point: two independent validators would eventually
 * disagree, and the direction they disagreed in would decide whether this endpoint became a way
 * to smuggle a request past {@code /authorize}.
 * <p>
 * The payoff over the front channel is that these errors come back as JSON, immediately, to an
 * authenticated client — rather than as a redirect the user only reaches after being bounced
 * through the browser.
 */
@RestController
public class ParController {

    private final PushedAuthorizationRequestService pushedAuthorizationRequestService;
    private final AuthorizeRequestHandler pipeline;

    public ParController(PushedAuthorizationRequestService pushedAuthorizationRequestService,
                          AuthorizePipelineFactory pipelineFactory) {
        this.pushedAuthorizationRequestService = pushedAuthorizationRequestService;
        this.pipeline = pipelineFactory.build();
    }

    @PostMapping(value = "/par", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<Map<String, Object>> push(
            @RequestParam Map<String, String> form,
            @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {

        ClientCredentials credentials = ClientCredentials.resolve(authorizationHeader,
                form.get("client_id"), form.get("client_secret"));

        // Validate BEFORE storing: an invalid request should never occupy a request_uri.
        pipeline.handle(new AuthorizeRequestContext(
                credentials.clientId(), form.get("redirect_uri"), form.get("response_type"),
                form.get("scope"), form.get("state"),
                form.get("code_challenge"), form.get("code_challenge_method"), form.get("nonce")));

        PushedAuthorizationRequest pushed = pushedAuthorizationRequestService.push(
                credentials.clientId(), credentials.clientSecret(), form.get("request_uri"),
                form.get("redirect_uri"), form.get("response_type"), form.get("scope"), form.get("state"),
                form.get("code_challenge"), form.get("code_challenge_method"), form.get("nonce"));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("request_uri", pushed.requestUri());
        body.put("expires_in", pushedAuthorizationRequestService.ttl().toSeconds());

        // 201, per RFC 9126 §2.2 — this endpoint creates a resource the client then references.
        return ResponseEntity.status(HttpStatus.CREATED).body(body);
    }
}
