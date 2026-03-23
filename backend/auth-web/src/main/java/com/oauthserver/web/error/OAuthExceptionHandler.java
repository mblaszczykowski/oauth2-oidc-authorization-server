package com.oauthserver.web.error;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.http.HttpMethod;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Error format compliant with RFC 6749 §5.2 for all JSON endpoints (/token,
 * /token/introspect, /token/revoke, /userinfo). AuthorizeController catches OAuthException
 * itself, because there the error sometimes has to come back as a redirect and sometimes as
 * a page.
 */
@RestControllerAdvice
public class OAuthExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(OAuthExceptionHandler.class);

    @ExceptionHandler(OAuthException.class)
    public ResponseEntity<Map<String, String>> handle(OAuthException e) {
        return respond(e.errorCode(), e.getMessage());
    }

    /**
     * Missing parameter, wrong content-type, wrong method — without this, the caller got
     * Boot's default error body ({@code {timestamp,status,error,path}}), which an OAuth client
     * can't parse.
     */
    @ExceptionHandler({MissingServletRequestParameterException.class,
            HttpMediaTypeNotSupportedException.class,
            HttpMessageNotReadableException.class,
            MethodArgumentTypeMismatchException.class})
    public ResponseEntity<Map<String, String>> handleMalformedRequest(Exception e) {
        return respond(OAuthErrorCode.INVALID_REQUEST, e.getMessage());
    }

    /**
     * RFC 9110 §15.5.6: a request to a known path with an unsupported method is a 405 with an
     * {@code Allow} header — not a 500. Without this it fell through to the catch-all below,
     * so a bare {@code GET /token} (a scanner, a curious browser, a mistyped curl) answered
     * {@code server_error} AND logged at ERROR, turning routine client mistakes into alert noise.
     */
    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, String>> handleMethodNotAllowed(HttpRequestMethodNotSupportedException e) {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("error", OAuthErrorCode.INVALID_REQUEST.wireValue());
        body.put("error_description", "Method not allowed");

        ResponseEntity.BodyBuilder builder = ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED);
        Set<HttpMethod> supported = e.getSupportedHttpMethods();
        if (supported != null && !supported.isEmpty()) {
            builder.allow(supported.toArray(new HttpMethod[0]));
        }
        return builder.body(body);
    }

    /**
     * A path that matches no controller and no static resource — same reasoning as the 405
     * handler above. Since {@code @RestControllerAdvice} has no scoping, this class catches
     * exceptions from the WHOLE app, not just the OAuth endpoints its own javadoc describes;
     * without this handler, a bare {@code GET /} (a browser sanity check, a health-check bot,
     * a stray link) fell through to the catch-all below and came back as a 500 {@code
     * server_error} with an ERROR-level log line, for a request that was never a server fault.
     */
    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Map<String, String>> handleNotFound(NoResourceFoundException e) {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("error", OAuthErrorCode.INVALID_REQUEST.wireValue());
        body.put("error_description", "Not found");
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(body);
    }

    /**
     * Last line of defense. An unexpected exception on an OAuth endpoint used to come back in
     * Boot's format and — worse — was NOT LOGGED ANYWHERE: a server_error went to the client
     * and vanished without a trace. This was the biggest observability gap in the whole module.
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleUnexpected(Exception e) {
        log.error("Unhandled error on an OAuth endpoint", e);
        return respond(OAuthErrorCode.SERVER_ERROR, "Internal server error");
    }

    private ResponseEntity<Map<String, String>> respond(OAuthErrorCode code, String description) {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("error", code.wireValue());
        body.put("error_description", description);

        ResponseEntity.BodyBuilder builder = ResponseEntity.status(HttpStatus.valueOf(code.defaultHttpStatus()));
        // RFC 6750 §3, RFC 6749 §5.2 and RFC 9110 §15.5.2: a 401 MUST carry WWW-Authenticate.
        // Compliant RP libraries use it to distinguish "refresh and retry" from "the token is
        // broken" — without the header they can't trigger a refresh.
        if (code.defaultHttpStatus() == 401) {
            builder.header(HttpHeaders.WWW_AUTHENTICATE, challengeFor(code, description));
        }
        return builder.body(body);
    }

    private String challengeFor(OAuthErrorCode code, String description) {
        String scheme = code == OAuthErrorCode.INVALID_TOKEN ? "Bearer" : "Basic";
        return "%s realm=\"oauth\", error=\"%s\", error_description=\"%s\""
                .formatted(scheme, code.wireValue(), sanitize(description));
    }

    /** Header values are a quoted-string — quotes and backslashes must go. */
    private String sanitize(String value) {
        return value == null ? "" : value.replace("\\", " ").replace("\"", " ");
    }
}
