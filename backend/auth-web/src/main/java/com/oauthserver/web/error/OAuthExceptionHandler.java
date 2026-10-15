package com.oauthserver.web.error;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

@RestControllerAdvice
public class OAuthExceptionHandler {

  private static final Logger log = LoggerFactory.getLogger(OAuthExceptionHandler.class);

  @ExceptionHandler(OAuthException.class)
  public ResponseEntity<Map<String, String>> handle(OAuthException e) {
    return respond(e.errorCode(), e.getMessage());
  }

  @ExceptionHandler({
    MissingServletRequestParameterException.class,
    HttpMessageNotReadableException.class,
    MethodArgumentTypeMismatchException.class
  })
  public ResponseEntity<Map<String, String>> handleMalformedRequest(Exception e) {
    return respond(OAuthErrorCode.INVALID_REQUEST, e.getMessage());
  }

  @ExceptionHandler(org.springframework.web.bind.MethodArgumentNotValidException.class)
  public ResponseEntity<Map<String, String>> handleValidation(
      org.springframework.web.bind.MethodArgumentNotValidException e) {
    return respond(OAuthErrorCode.INVALID_REQUEST, "Invalid client metadata");
  }

  @ExceptionHandler(org.springframework.web.server.ResponseStatusException.class)
  public ResponseEntity<Map<String, String>> handleStatus(
      org.springframework.web.server.ResponseStatusException e) {
    return ResponseEntity.status(e.getStatusCode())
        .body(
            Map.of(
                "error",
                "invalid_request",
                "error_description",
                e.getReason() == null ? "Request rejected" : e.getReason()));
  }

  @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
  public ResponseEntity<Map<String, String>> handleMediaType(HttpMediaTypeNotSupportedException e) {
    return ResponseEntity.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE)
        .body(Map.of("error", "invalid_request", "error_description", "Unsupported media type"));
  }

  @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
  public ResponseEntity<Map<String, String>> handleMethodNotAllowed(
      HttpRequestMethodNotSupportedException e) {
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

  @ExceptionHandler(NoResourceFoundException.class)
  public ResponseEntity<Map<String, String>> handleNotFound(NoResourceFoundException e) {
    Map<String, String> body = new LinkedHashMap<>();
    body.put("error", OAuthErrorCode.INVALID_REQUEST.wireValue());
    body.put("error_description", "Not found");
    return ResponseEntity.status(HttpStatus.NOT_FOUND).body(body);
  }

  @ExceptionHandler(Exception.class)
  public ResponseEntity<Map<String, String>> handleUnexpected(Exception e) {
    log.error("Unhandled error on an OAuth endpoint", e);
    return respond(OAuthErrorCode.SERVER_ERROR, "Internal server error");
  }

  private ResponseEntity<Map<String, String>> respond(OAuthErrorCode code, String description) {
    Map<String, String> body = new LinkedHashMap<>();
    body.put("error", code.wireValue());
    body.put("error_description", description);

    ResponseEntity.BodyBuilder builder =
        ResponseEntity.status(HttpStatus.valueOf(code.defaultHttpStatus()));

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

  private String sanitize(String value) {
    return value == null
        ? ""
        : value.replaceAll("[\\x00-\\x1f\\x7f]", " ").replace("\\", " ").replace("\"", " ");
  }
}
