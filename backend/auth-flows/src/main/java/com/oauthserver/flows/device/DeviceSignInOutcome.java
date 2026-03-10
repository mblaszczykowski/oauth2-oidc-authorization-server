package com.oauthserver.flows.device;

import com.oauthserver.core.model.DeviceAuthorization;

/**
 * Result of signing in on the RFC 8628 verification page. The device-flow counterpart to
 * {@link com.oauthserver.flows.authorize.LoginOutcome}, sealed for the same reason: the
 * verification page must handle every branch, and a missing branch here is a page that shows
 * the consent form to someone who never proved who they are.
 */
public sealed interface DeviceSignInOutcome {

    /**
     * @param authorization already stored with the user bound to it, and carrying the
     *                      verification handle the browser has to send back with its decision
     */
    record Success(DeviceAuthorization authorization) implements DeviceSignInOutcome {
    }

    /** Wrong username or wrong password — deliberately NOT distinguished (user enumeration). */
    record InvalidCredentials() implements DeviceSignInOutcome {
    }

    /** Too many failed attempts for this username. */
    record LockedOut() implements DeviceSignInOutcome {
    }
}
