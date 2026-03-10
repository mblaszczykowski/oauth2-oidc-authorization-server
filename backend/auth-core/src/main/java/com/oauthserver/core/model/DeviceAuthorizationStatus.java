package com.oauthserver.core.model;

/**
 * Where an RFC 8628 device authorization stands. The polling client at {@code /token} maps
 * these onto the §3.5 error codes, which is why {@link #DENIED} is a state rather than a
 * deletion: a deleted record is indistinguishable from an unknown {@code device_code}, so the
 * device would be told {@code invalid_grant} and keep polling instead of learning
 * {@code access_denied} and stopping.
 */
public enum DeviceAuthorizationStatus {
    /** The user has not reached the verification page yet, or has not decided. */
    PENDING,
    /** The user signed in and approved — the next poll exchanges the device code for tokens. */
    APPROVED,
    /** The user explicitly rejected the request. */
    DENIED
}
