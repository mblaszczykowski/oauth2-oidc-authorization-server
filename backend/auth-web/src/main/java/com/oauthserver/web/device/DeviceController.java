package com.oauthserver.web.device;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.flows.device.DeviceSignInOutcome;
import com.oauthserver.flows.device.DeviceUserCodes;
import com.oauthserver.flows.device.DeviceVerificationService;
import com.oauthserver.web.view.SimplePage;
import java.util.Optional;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DeviceController {

  private static final String STEP_SIGN_IN = "sign-in";
  private static final String STEP_DECISION = "decision";

  private static final String UNKNOWN_CODE =
      "That code is not valid any more. Check the device and try again.";

  private final DeviceVerificationService verificationService;

  public DeviceController(DeviceVerificationService verificationService) {
    this.verificationService = verificationService;
  }

  @GetMapping(value = "/device", produces = MediaType.TEXT_HTML_VALUE)
  public ResponseEntity<String> verificationForm(
      @RequestParam(value = "user_code", required = false) String userCode, CsrfToken csrfToken) {
    return ResponseEntity.ok()
        .contentType(MediaType.TEXT_HTML)
        .body(renderSignInForm(userCode, csrfToken, null));
  }

  @PostMapping(
      value = "/device",
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
      produces = MediaType.TEXT_HTML_VALUE)
  public ResponseEntity<String> submit(
      @RequestParam("user_code") String userCode,
      @RequestParam(value = "step", defaultValue = STEP_SIGN_IN) String step,
      @RequestParam(value = "username", required = false) String username,
      @RequestParam(value = "password", required = false) String password,
      @RequestParam(value = "handle", required = false) String handle,
      @RequestParam(value = "approved", defaultValue = "false") boolean approved,
      CsrfToken csrfToken) {

    Optional<DeviceAuthorization> maybeAuthorization = verificationService.findPending(userCode);
    if (maybeAuthorization.isEmpty()) {
      return html(HttpStatus.BAD_REQUEST, renderSignInForm(userCode, csrfToken, UNKNOWN_CODE));
    }
    DeviceAuthorization authorization = maybeAuthorization.get();

    Optional<Client> client = verificationService.findClient(authorization);
    if (client.isEmpty()) {
      return SimplePage.error(
          HttpStatus.BAD_REQUEST,
          "Error",
          "The application is no longer registered",
          "Contact the provider of the device that showed you this code.");
    }

    return STEP_DECISION.equals(step)
        ? decide(authorization, handle, approved, client.get(), csrfToken)
        : signIn(authorization, username, password, client.get(), csrfToken);
  }

  private ResponseEntity<String> signIn(
      DeviceAuthorization authorization,
      String username,
      String password,
      Client client,
      CsrfToken csrfToken) {
    return switch (verificationService.signIn(authorization, username, password)) {
      case DeviceSignInOutcome.Success(var bound) ->
          ResponseEntity.ok()
              .contentType(MediaType.TEXT_HTML)
              .body(renderConsentForm(bound, client, csrfToken));
      case DeviceSignInOutcome.LockedOut ignored ->
          html(
              HttpStatus.TOO_MANY_REQUESTS,
              renderSignInForm(
                  authorization.userCode(),
                  csrfToken,
                  "Too many failed sign-in attempts. Please try again in 15 minutes."));
      case DeviceSignInOutcome.InvalidCredentials ignored ->
          html(
              HttpStatus.UNAUTHORIZED,
              renderSignInForm(
                  authorization.userCode(), csrfToken, "Incorrect username or password"));
    };
  }

  private ResponseEntity<String> decide(
      DeviceAuthorization authorization,
      String handle,
      boolean approved,
      Client client,
      CsrfToken csrfToken) {

    if (!verificationService.isVerifiedBy(authorization, handle)) {
      return html(
          HttpStatus.BAD_REQUEST,
          renderSignInForm(
              authorization.userCode(), csrfToken, "Please sign in again to continue."));
    }

    if (!approved) {
      if (!verificationService.deny(authorization)) return SimplePage.sessionExpired();
      return ResponseEntity.ok()
          .contentType(MediaType.TEXT_HTML)
          .body(
              SimplePage.wrap(
                  "Device",
                  """
                    <h1>Request denied</h1>
                    <p>%s will not get access. You can close this page.</p>
                    """
                      .formatted(SimplePage.esc(client.name()))));
    }

    if (!verificationService.approve(authorization)) return SimplePage.sessionExpired();
    return ResponseEntity.ok()
        .contentType(MediaType.TEXT_HTML)
        .body(
            SimplePage.wrap(
                "Device",
                """
                <h1>You're all set</h1>
                <p>%s now has access. Go back to your device — it should continue on its own.</p>
                """
                    .formatted(SimplePage.esc(client.name()))));
  }

  private String renderSignInForm(String userCode, CsrfToken csrfToken, String error) {
    String errorHtml = error != null ? "<p class=\"error\">" + SimplePage.esc(error) + "</p>" : "";
    String body =
        """
                <h1>Connect your device</h1>
                <p>Enter the code shown on your device and sign in to approve it.</p>
                %s
                <form method="post" action="/device">
                    <input type="hidden" name="step" value="%s">
                    <input type="hidden" name="%s" value="%s">
                    <label>Code</label>
                    <input type="text" name="user_code" value="%s" autocomplete="off" autofocus required>
                    <label>Username</label>
                    <input type="text" name="username" required>
                    <label>Password</label>
                    <input type="password" name="password" required>
                    <button type="submit">Continue</button>
                </form>
                """
            .formatted(
                errorHtml,
                STEP_SIGN_IN,
                SimplePage.esc(csrfToken.getParameterName()),
                SimplePage.esc(csrfToken.getToken()),
                SimplePage.esc(DeviceUserCodes.format(userCode)));
    return SimplePage.wrap("Connect your device", body);
  }

  private String renderConsentForm(
      DeviceAuthorization authorization, Client client, CsrfToken csrfToken) {
    StringBuilder scopeList = new StringBuilder();
    for (String scope : authorization.requestedScope()) {
      scopeList.append("<li>").append(SimplePage.esc(scopeDescription(scope))).append("</li>");
    }
    String body =
        """
                <h1>%s is requesting access</h1>
                <p>Approving this connects the device showing code <strong>%s</strong>.</p>
                <ul class="scope-list">%s</ul>
                <form method="post" action="/device">
                    <input type="hidden" name="step" value="%s">
                    <input type="hidden" name="user_code" value="%s">
                    <input type="hidden" name="handle" value="%s">
                    <input type="hidden" name="%s" value="%s">
                    <div class="actions">
                        <button type="submit" name="approved" value="true">Allow</button>
                        <button type="submit" name="approved" value="false" class="deny">Deny</button>
                    </div>
                </form>
                """
            .formatted(
                SimplePage.esc(client.name()),
                SimplePage.esc(DeviceUserCodes.format(authorization.userCode())),
                scopeList,
                STEP_DECISION,
                SimplePage.esc(authorization.userCode()),
                SimplePage.esc(authorization.verificationHandle()),
                SimplePage.esc(csrfToken.getParameterName()),
                SimplePage.esc(csrfToken.getToken()));
    return SimplePage.wrap("Approve device", body);
  }

  private String scopeDescription(String scope) {
    return switch (scope) {
      case "openid" -> "Confirm your identity";
      case "profile" -> "Basic profile information (username)";
      case "email" -> "Email address";
      default -> scope;
    };
  }

  private static ResponseEntity<String> html(HttpStatus status, String body) {
    return ResponseEntity.status(status).contentType(MediaType.TEXT_HTML).body(body);
  }
}
