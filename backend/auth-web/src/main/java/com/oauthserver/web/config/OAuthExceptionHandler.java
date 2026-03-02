package com.oauthserver.web.config;

import com.oauthserver.core.exception.OAuthException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Format błędu zgodny z RFC 6749 §5.2 dla wszystkich czysto-JSON-owych endpointów (/token,
 * /token/introspect, /token/revoke, /userinfo). AuthorizeController łapie OAuthException
 * sam, bo tam błąd czasem musi wrócić jako redirect, a czasem jako strona — ten advice
 * nigdy się do niego nie odpala (wyjątek jest złapany lokalnie zanim opuści kontroler).
 */
@RestControllerAdvice
public class OAuthExceptionHandler {

    @ExceptionHandler(OAuthException.class)
    public ResponseEntity<Map<String, String>> handle(OAuthException e) {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("error", e.errorCode().wireValue());
        body.put("error_description", e.getMessage());
        return ResponseEntity.status(HttpStatus.valueOf(e.errorCode().defaultHttpStatus())).body(body);
    }
}
