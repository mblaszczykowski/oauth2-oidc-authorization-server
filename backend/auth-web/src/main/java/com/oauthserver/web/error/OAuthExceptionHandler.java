package com.oauthserver.web.error;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Format błędu zgodny z RFC 6749 §5.2 dla wszystkich JSON-owych endpointów (/token,
 * /token/introspect, /token/revoke, /userinfo). AuthorizeController łapie OAuthException sam,
 * bo tam błąd czasem musi wrócić jako redirect, a czasem jako strona.
 */
@RestControllerAdvice
public class OAuthExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(OAuthExceptionHandler.class);

    @ExceptionHandler(OAuthException.class)
    public ResponseEntity<Map<String, String>> handle(OAuthException e) {
        return respond(e.errorCode(), e.getMessage());
    }

    /**
     * Brakujący parametr, zły content-type, zła metoda — bez tego wracał domyślny błąd Boota
     * ({@code {timestamp,status,error,path}}), którego klient OAuth nie umie sparsować.
     */
    @ExceptionHandler({MissingServletRequestParameterException.class,
            HttpMediaTypeNotSupportedException.class,
            HttpMessageNotReadableException.class,
            MethodArgumentTypeMismatchException.class})
    public ResponseEntity<Map<String, String>> handleMalformedRequest(Exception e) {
        return respond(OAuthErrorCode.INVALID_REQUEST, e.getMessage());
    }

    /**
     * Ostatnia linia obrony. Wcześniej nieoczekiwany wyjątek na endpointcie OAuth wracał w
     * formacie Boota i — co gorsza — NIE BYŁ NIGDZIE LOGOWANY: server_error szedł do klienta
     * i znikał bez śladu. To była największa dziura w obserwowalności całego modułu.
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleUnexpected(Exception e) {
        log.error("Nieobsłużony błąd na endpointcie OAuth", e);
        return respond(OAuthErrorCode.SERVER_ERROR, "Wewnętrzny błąd serwera");
    }

    private ResponseEntity<Map<String, String>> respond(OAuthErrorCode code, String description) {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("error", code.wireValue());
        body.put("error_description", description);

        ResponseEntity.BodyBuilder builder = ResponseEntity.status(HttpStatus.valueOf(code.defaultHttpStatus()));
        // RFC 6750 §3, RFC 6749 §5.2 i RFC 9110 §15.5.2: 401 MUSI nieść WWW-Authenticate.
        // Konformujące biblioteki RP używają go, żeby odróżnić "odśwież i ponów" od
        // "token jest zepsuty" — bez nagłówka nie potrafią wywołać refresh.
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

    /** Wartości w nagłówku są quoted-string — cudzysłów i backslash muszą zniknąć. */
    private String sanitize(String value) {
        return value == null ? "" : value.replace("\\", " ").replace("\"", " ");
    }
}
