package com.oauthserver.core.model;

/**
 * What a user is allowed to be, as opposed to what a token is allowed to do.
 * <p>
 * Deliberately separate from scope, and both are required to reach {@code /admin/**}. A scope is
 * a delegation: it says the USER agreed this client may act in that capacity. A role is an
 * attribute of the user themselves. Checking only the scope would let any user consent to an
 * {@code admin}-scoped client and become an administrator; checking only the role would let any
 * client the admin ever logged into act with their full authority. The two answer different
 * questions and neither substitutes for the other.
 */
public enum Role {
    ADMIN
}
