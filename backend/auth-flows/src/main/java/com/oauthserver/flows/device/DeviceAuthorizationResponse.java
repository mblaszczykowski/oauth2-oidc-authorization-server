package com.oauthserver.flows.device;

/**
 * The RFC 8628 §3.2 device authorization response. Field-for-field what the device receives —
 * the controller only renames the members to their snake_case wire spellings.
 *
 * @param deviceCode              the only time the raw device code exists outside the device;
 *                                the store holds nothing but its SHA-256
 * @param userCode                display form, with its dash
 * @param verificationUri         short enough to be read aloud or typed from a screen (§3.2
 *                                calls this out explicitly)
 * @param verificationUriComplete the same URI with the user code already in it, for the QR code
 *                                a device shows instead of asking anyone to type
 * @param expiresInSeconds        lifetime of BOTH codes
 * @param intervalSeconds         minimum gap between polls of {@code /token}
 */
public record DeviceAuthorizationResponse(
        String deviceCode,
        String userCode,
        String verificationUri,
        String verificationUriComplete,
        long expiresInSeconds,
        long intervalSeconds
) {
}
