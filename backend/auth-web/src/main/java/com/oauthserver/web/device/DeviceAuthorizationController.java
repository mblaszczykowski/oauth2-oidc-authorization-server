package com.oauthserver.web.device;

import com.oauthserver.flows.device.DeviceAuthorizationResponse;
import com.oauthserver.flows.device.DeviceAuthorizationService;
import com.oauthserver.web.security.ClientCredentials;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * RFC 8628 §3.1–3.2 — {@code POST /device_authorization}.
 * <p>
 * Credential resolution is {@link ClientCredentials#resolve}, the same call
 * {@code TokenController} and {@code ParController} make, so a device authenticates with
 * client_secret_basic or client_secret_post exactly as it will a moment later at
 * {@code /token} — §3.1 requires precisely that, and a second, subtly different parser here is
 * how the three copies this method used to have ended up disagreeing (see the comment on
 * {@code ClientCredentials}).
 * <p>
 * Nothing in the response is a URI the caller supplied: {@code verification_uri} is built from
 * the configured issuer. This grant has no {@code redirect_uri} at any point, so it contributes
 * no open-redirect surface at all (ADR-0004) — there is simply nowhere for a client-controlled
 * URL to enter.
 */
@RestController
public class DeviceAuthorizationController {

    private final DeviceAuthorizationService deviceAuthorizationService;

    public DeviceAuthorizationController(DeviceAuthorizationService deviceAuthorizationService) {
        this.deviceAuthorizationService = deviceAuthorizationService;
    }

    @PostMapping(value = "/device_authorization", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public Map<String, Object> deviceAuthorization(
            @RequestParam Map<String, String> form,
            @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {

        ClientCredentials credentials = ClientCredentials.resolve(authorizationHeader,
                form.get("client_id"), form.get("client_secret"));

        DeviceAuthorizationResponse issued = deviceAuthorizationService.authorize(
                credentials.clientId(), credentials.clientSecret(), form.get("scope"));

        // LinkedHashMap, and in §3.2's own order — the response is something a device developer
        // reads in a terminal while debugging why their television will not log in.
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
