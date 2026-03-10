package com.oauthserver.web.device;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.flows.device.DeviceSignInOutcome;
import com.oauthserver.flows.device.DeviceUserCodes;
import com.oauthserver.flows.device.DeviceVerificationService;
import com.oauthserver.web.view.SimplePage;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Optional;

/**
 * RFC 8628 §3.3 — the verification page a user opens on a phone or laptop while a device waits.
 * <p>
 * Three steps, all on {@code /device}: enter the code and sign in, approve or deny, done. As
 * with {@code /login} and {@code /consent} this controller is HTTP only — it parses a form,
 * asks {@link DeviceVerificationService}, and renders; every decision lives in the domain layer
 * (ADR-0006).
 * <p>
 * <b>Why the code and the credentials are on one form.</b> {@code /login} exists to authenticate
 * for a specific {@code /authorize} session and redirects to {@code /consent} when it succeeds,
 * which issues an authorization code and 302s to the client's {@code redirect_uri} — a device
 * authorization has neither, so it cannot borrow that page. And this design deliberately does
 * not model a persistent browser session (see {@code LoginController}), so there is no signed-in
 * user to inherit from a previous request: the credentials have to arrive with the code.
 * <b>The mechanism is still the shared one</b> — {@code UserAuthenticator}, hence the same
 * lockout, the same constant-time comparison and the same LoginSucceeded/LoginFailed events —
 * and the authenticated session is the device authorization's own
 * {@code userId}/{@code authenticatedAt}, checked with {@code isAuthenticated()} the way
 * {@code ConsentController} checks it.
 * <p>
 * EVERY dynamic value below goes through {@link SimplePage#esc} — client names and scope names
 * come from a client registration, i.e. from outside this code, and this page holds both the
 * CSRF token and the button that authorizes a device.
 */
@RestController
public class DeviceController {

    private static final String STEP_SIGN_IN = "sign-in";
    private static final String STEP_DECISION = "decision";

    /** Identical for a malformed code, an unknown one, an expired one and one already decided —
     *  see {@code DeviceVerificationService.findPending} for why they are not distinguished. */
    private static final String UNKNOWN_CODE = "That code is not valid any more. Check the device and try again.";

    private final DeviceVerificationService verificationService;

    public DeviceController(DeviceVerificationService verificationService) {
        this.verificationService = verificationService;
    }

    /** {@code user_code} is optional and only ever a prefill — it is what makes
     *  {@code verification_uri_complete} (and the QR code built from it) worth having. */
    @GetMapping(value = "/device", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> verificationForm(
            @RequestParam(value = "user_code", required = false) String userCode, CsrfToken csrfToken) {
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML)
                .body(renderSignInForm(userCode, csrfToken, null));
    }

    @PostMapping(value = "/device", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
            produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> submit(@RequestParam("user_code") String userCode,
                                          @RequestParam(value = "step", defaultValue = STEP_SIGN_IN) String step,
                                          @RequestParam(value = "username", required = false) String username,
                                          @RequestParam(value = "password", required = false) String password,
                                          @RequestParam(value = "handle", required = false) String handle,
                                          @RequestParam(value = "approved", defaultValue = "false") boolean approved,
                                          CsrfToken csrfToken) {
        // Resolved before anything is rendered, so the form is never re-rendered around an
        // unvalidated user_code — the reflected-XSS shape that LoginController's POST had.
        Optional<DeviceAuthorization> maybeAuthorization = verificationService.findPending(userCode);
        if (maybeAuthorization.isEmpty()) {
            return html(HttpStatus.BAD_REQUEST, renderSignInForm(userCode, csrfToken, UNKNOWN_CODE));
        }
        DeviceAuthorization authorization = maybeAuthorization.get();

        Optional<Client> client = verificationService.findClient(authorization);
        if (client.isEmpty()) {
            return SimplePage.error(HttpStatus.BAD_REQUEST, "Error", "The application is no longer registered",
                    "Contact the provider of the device that showed you this code.");
        }

        return STEP_DECISION.equals(step)
                ? decide(authorization, handle, approved, client.get(), csrfToken)
                : signIn(authorization, username, password, client.get(), csrfToken);
    }

    private ResponseEntity<String> signIn(DeviceAuthorization authorization, String username, String password,
                                           Client client, CsrfToken csrfToken) {
        return switch (verificationService.signIn(authorization, username, password)) {
            case DeviceSignInOutcome.Success(var bound) ->
                    ResponseEntity.ok().contentType(MediaType.TEXT_HTML)
                            .body(renderConsentForm(bound, client, csrfToken));
            case DeviceSignInOutcome.LockedOut ignored -> html(HttpStatus.TOO_MANY_REQUESTS,
                    renderSignInForm(authorization.userCode(), csrfToken,
                            "Too many failed sign-in attempts. Please try again in 15 minutes."));
            case DeviceSignInOutcome.InvalidCredentials ignored -> html(HttpStatus.UNAUTHORIZED,
                    renderSignInForm(authorization.userCode(), csrfToken, "Incorrect username or password"));
        };
    }

    private ResponseEntity<String> decide(DeviceAuthorization authorization, String handle, boolean approved,
                                           Client client, CsrfToken csrfToken) {
        // CRITICAL, and the same omission ADR-0006 records against POST /consent: a CSRF token
        // is handed to anyone who performs a GET, so "this POST carried a CSRF token, therefore
        // whoever sent it signed in" is not an argument. The device authorization must say so
        // itself — and the handle must match, because the user code alone is short enough to
        // read off a screen across a room.
        if (!verificationService.isVerifiedBy(authorization, handle)) {
            return html(HttpStatus.BAD_REQUEST,
                    renderSignInForm(authorization.userCode(), csrfToken, "Please sign in again to continue."));
        }

        if (!approved) {
            verificationService.deny(authorization);
            return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(SimplePage.wrap("Device", """
                    <h1>Request denied</h1>
                    <p>%s will not get access. You can close this page.</p>
                    """.formatted(SimplePage.esc(client.name()))));
        }

        verificationService.approve(authorization);
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(SimplePage.wrap("Device", """
                <h1>You're all set</h1>
                <p>%s now has access. Go back to your device — it should continue on its own.</p>
                """.formatted(SimplePage.esc(client.name()))));
    }

    private String renderSignInForm(String userCode, CsrfToken csrfToken, String error) {
        String errorHtml = error != null ? "<p class=\"error\">" + SimplePage.esc(error) + "</p>" : "";
        String body = """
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
                """.formatted(errorHtml, STEP_SIGN_IN,
                        SimplePage.esc(csrfToken.getParameterName()), SimplePage.esc(csrfToken.getToken()),
                        // Whatever the user (or the device's QR code) sent, echoed back into an
                        // attribute — esc() is the only thing between that and stored XSS on the
                        // page carrying the CSRF token.
                        SimplePage.esc(DeviceUserCodes.format(userCode)));
        return SimplePage.wrap("Connect your device", body);
    }

    private String renderConsentForm(DeviceAuthorization authorization, Client client, CsrfToken csrfToken) {
        StringBuilder scopeList = new StringBuilder();
        for (String scope : authorization.requestedScope()) {
            scopeList.append("<li>").append(SimplePage.esc(scopeDescription(scope))).append("</li>");
        }
        String body = """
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
                """.formatted(SimplePage.esc(client.name()),
                        SimplePage.esc(DeviceUserCodes.format(authorization.userCode())), scopeList,
                        STEP_DECISION,
                        SimplePage.esc(authorization.userCode()),
                        SimplePage.esc(authorization.verificationHandle()),
                        SimplePage.esc(csrfToken.getParameterName()), SimplePage.esc(csrfToken.getToken()));
        return SimplePage.wrap("Approve device", body);
    }

    /** Same wording as {@code ConsentController} — a scope means the same thing whichever
     *  screen asks about it, and two descriptions of "openid" would be one description too many. */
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
