package com.oauthserver.web.device;

import com.oauthserver.flows.device.DeviceGrantException;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Renders the three RFC 8628 §3.5 error codes that RFC 6749 §5.2 does not have.
 * <p>
 * {@code OAuthExceptionHandler} answers every {@code OAuthException} with
 * {@code errorCode().wireValue()}, and {@link com.oauthserver.core.exception.OAuthErrorCode} is
 * deliberately the closed §5.2 set — so {@code authorization_pending}, {@code slow_down} and
 * {@code expired_token} have no constant to come from. They cannot be dropped either: they are
 * the entire vocabulary a device has for telling "still waiting" from "back off" from "start
 * over" (see {@link DeviceGrantException}).
 * <p>
 * {@code HIGHEST_PRECEDENCE} is load-bearing, not tidiness. Spring consults
 * {@code @ControllerAdvice} beans in order and takes the first one that can handle the
 * exception; {@code OAuthExceptionHandler} declares {@code @ExceptionHandler(OAuthException.class)},
 * which matches this subclass too. Without an explicit order both advices sit at
 * {@code LOWEST_PRECEDENCE} and which one wins is whatever order the beans happened to be
 * discovered in — i.e. every device client's protocol would depend on classpath scanning order.
 * <p>
 * All three are 400s: §3.5 says the response format is RFC 6749 §5.2's, and none of these is a
 * client-authentication failure, so 401 would send well-behaved libraries off re-authenticating
 * a client that is perfectly authenticated.
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class DeviceGrantErrorHandler {

    @ExceptionHandler(DeviceGrantException.class)
    public ResponseEntity<Map<String, String>> handle(DeviceGrantException e) {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("error", e.error().wireValue());
        body.put("error_description", e.getMessage());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(body);
    }
}
