package com.oauthserver.flows.device;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;

/**
 * The four token-endpoint errors RFC 8628 §3.5 adds on top of RFC 6749 §5.2.
 * <p>
 * Three of them — {@code authorization_pending}, {@code slow_down}, {@code expired_token} — are
 * not in the §5.2 registry, and {@link OAuthErrorCode} is deliberately that closed set. They
 * carry the whole protocol of this grant: a device client distinguishes "keep waiting" from
 * "slow down" from "start over" purely by this string, so collapsing them into
 * {@code invalid_grant} would leave a television with no way to tell a user who has not
 * finished from a code that died ten minutes ago — it would either give up on a working flow
 * or poll a dead one forever.
 * <p>
 * The exception still extends {@link OAuthException} and still carries a §5.2 code, so if it
 * ever escapes past {@code DeviceGrantErrorHandler} the client gets a wrong-but-sane
 * {@code invalid_grant} rather than a 500. Once {@link OAuthErrorCode} gains the three
 * constants, this class and that handler collapse into ordinary {@code OAuthException}s.
 */
public class DeviceGrantException extends OAuthException {

    /** @param wireValue the value of the {@code error} member in the token error response */
    public enum Error {
        /** The user has not finished at the verification URI yet. Keep polling. */
        AUTHORIZATION_PENDING("authorization_pending", OAuthErrorCode.INVALID_GRANT),
        /** Polled faster than {@code interval}. A variant of {@code authorization_pending}. */
        SLOW_DOWN("slow_down", OAuthErrorCode.INVALID_GRANT),
        /** The device code's lifetime elapsed. The device must start a new authorization. */
        EXPIRED_TOKEN("expired_token", OAuthErrorCode.INVALID_GRANT),
        /** The user said no. The device must stop polling. */
        ACCESS_DENIED("access_denied", OAuthErrorCode.ACCESS_DENIED);

        private final String wireValue;
        private final OAuthErrorCode fallback;

        Error(String wireValue, OAuthErrorCode fallback) {
            this.wireValue = wireValue;
            this.fallback = fallback;
        }

        public String wireValue() {
            return wireValue;
        }
    }

    private final Error error;

    public DeviceGrantException(Error error, String message) {
        // Never redirectable: this grant has no redirect_uri to send anything to (see the
        // class comment on DeviceCodeFlow), so the flag is pinned rather than defaulted.
        super(error.fallback, message, false);
        this.error = error;
    }

    public Error error() {
        return error;
    }
}
