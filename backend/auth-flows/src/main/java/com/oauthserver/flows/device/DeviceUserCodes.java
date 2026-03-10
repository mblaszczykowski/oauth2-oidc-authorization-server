package com.oauthserver.flows.device;

import java.security.SecureRandom;
import java.util.Locale;

/**
 * The user code from RFC 8628 §3.2 — the string a television prints and a human retypes on a
 * phone. Every property here is driven by that one sentence.
 * <p>
 * <b>The alphabet.</b> 20 upper-case letters with every pair that survives a bad screen, a
 * camera phone or sloppy handwriting removed: no {@code O} (zero), no {@code I} or {@code L}
 * (one), no {@code S} (five), no {@code Z} (two), and no digits at all, so none of those pairs
 * can even arise. {@code U} is dropped as well, because it and {@code V} are the same glyph in
 * a condensed font. RFC 8628 §6.1 suggests exactly this kind of reduced set; the cost of a
 * mistyped character is a user who gives up, not a security event, but it is the failure mode
 * that actually happens.
 * <p>
 * <b>The length.</b> 8 characters is 20^8 ≈ 34.5 bits — far below a device code and
 * deliberately so, because nobody types 256 bits off a screen. §5.1 is explicit that this is
 * only safe when guessing is throttled, which is why the verification endpoint has to be rate
 * limited and why the code dies with the 10-minute device authorization rather than lingering.
 * <p>
 * <b>The dash.</b> Presentation only. It is inserted for the user and stripped again on the
 * way in, so a user who omits it, or types the code in lower case, still gets in — the store
 * only ever sees the normalized spelling.
 */
public final class DeviceUserCodes {

    private static final String ALPHABET = "ABCDEFGHJKMNPQRTVWXY";
    private static final int LENGTH = 8;
    private static final int GROUP_SIZE = 4;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private DeviceUserCodes() {
    }

    /** @return the normalized form, e.g. {@code "BCDFGHJK"} */
    public static String generate() {
        StringBuilder code = new StringBuilder(LENGTH);
        for (int i = 0; i < LENGTH; i++) {
            // nextInt(bound) is rejection-sampled by the JDK, so all 20 symbols stay equally
            // likely; "% ALPHABET.length()" over a random byte would not be, and at this length
            // the bias is measurable.
            code.append(ALPHABET.charAt(SECURE_RANDOM.nextInt(ALPHABET.length())));
        }
        return code.toString();
    }

    /** @return the display form, e.g. {@code "BCDF-GHJK"} */
    public static String format(String normalized) {
        if (normalized == null || normalized.length() != LENGTH) {
            return normalized;
        }
        return normalized.substring(0, GROUP_SIZE) + "-" + normalized.substring(GROUP_SIZE);
    }

    /**
     * Upper-cases and strips everything that is not a letter or a digit, so {@code "bcdf-ghjk"},
     * {@code "BCDF GHJK"} and {@code "BCDFGHJK"} are one code.
     *
     * @return {@code null} when the result cannot be a user code at all — wrong length, or a
     *         character outside the alphabet. Callers treat that identically to "no such code":
     *         answering "that is not a valid code" separately from "that code does not exist"
     *         would tell a guesser which half of the search space to stop exploring.
     */
    public static String normalize(String raw) {
        if (raw == null) {
            return null;
        }
        StringBuilder normalized = new StringBuilder(LENGTH);
        for (char c : raw.toUpperCase(Locale.ROOT).toCharArray()) {
            if (Character.isLetterOrDigit(c)) {
                normalized.append(c);
            }
        }
        if (normalized.length() != LENGTH) {
            return null;
        }
        for (int i = 0; i < normalized.length(); i++) {
            if (ALPHABET.indexOf(normalized.charAt(i)) < 0) {
                return null;
            }
        }
        return normalized.toString();
    }
}
