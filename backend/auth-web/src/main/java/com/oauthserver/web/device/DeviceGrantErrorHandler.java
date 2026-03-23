package com.oauthserver.web.device;

import com.oauthserver.flows.device.DeviceGrantException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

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
