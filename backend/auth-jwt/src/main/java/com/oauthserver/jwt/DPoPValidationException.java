package com.oauthserver.jwt;

/** A DPoP proof (RFC 9449) that is absent, malformed, unverifiable, or does not match the
 *  request it was presented with. */
public class DPoPValidationException extends RuntimeException {

    public DPoPValidationException(String message) {
        super(message);
    }
}
