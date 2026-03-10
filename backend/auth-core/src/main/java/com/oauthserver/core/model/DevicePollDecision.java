package com.oauthserver.core.model;

import java.time.Duration;

/**
 * Result of registering one poll of {@code /token} against a device code (RFC 8628 §3.5).
 *
 * @param tooSoon  the client polled before {@code interval} had elapsed since its previous
 *                 poll — the answer is {@code slow_down} instead of {@code authorization_pending}
 * @param interval the interval the client must respect from now on. After a {@code slow_down}
 *                 this is 5 seconds LARGER than before: §3.5 says the increase is permanent for
 *                 that device code, so a client that ignores the hint keeps being told to wait
 *                 longer rather than being let back in at the original rate.
 */
public record DevicePollDecision(boolean tooSoon, Duration interval) {
}
