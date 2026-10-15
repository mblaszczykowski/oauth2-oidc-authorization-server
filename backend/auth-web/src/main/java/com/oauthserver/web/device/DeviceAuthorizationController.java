package com.oauthserver.web.device;

import com.oauthserver.flows.device.DeviceAuthorizationResponse;
import com.oauthserver.flows.device.DeviceAuthorizationService;
import com.oauthserver.web.security.ClientCredentials;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DeviceAuthorizationController {

  private final DeviceAuthorizationService deviceAuthorizationService;

  public DeviceAuthorizationController(DeviceAuthorizationService deviceAuthorizationService) {
    this.deviceAuthorizationService = deviceAuthorizationService;
  }

  @PostMapping(
      value = "/device_authorization",
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
  public Map<String, Object> deviceAuthorization(
      @RequestParam Map<String, String> form,
      @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {

    ClientCredentials credentials =
        ClientCredentials.resolve(
            authorizationHeader, form.get("client_id"), form.get("client_secret"));

    DeviceAuthorizationResponse issued =
        deviceAuthorizationService.authorize(
            credentials.clientId(),
            credentials.clientSecret(),
            form.get("scope"),
            credentials.authMethod());

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("device_code", issued.deviceCode());
    body.put("user_code", issued.userCode());
    body.put("verification_uri", issued.verificationUri());
    body.put("verification_uri_complete", issued.verificationUriComplete());
    body.put("expires_in", issued.expiresInSeconds());
    body.put("interval", issued.intervalSeconds());
    return body;
  }
}
