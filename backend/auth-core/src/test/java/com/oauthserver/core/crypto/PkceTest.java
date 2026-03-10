package com.oauthserver.core.crypto;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PkceTest {

    // RFC 7636 Appendix B official test vector.
    private static final String RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Test
    void computesTheOfficialRfc7636AppendixBTestVector() {
        assertThat(Pkce.challengeFromVerifier(RFC_VERIFIER)).isEqualTo(RFC_CHALLENGE);
    }

    @Test
    void verifySucceedsForTheOfficialRfc7636TestVector() {
        assertThat(Pkce.verify(RFC_VERIFIER, RFC_CHALLENGE)).isTrue();
    }

    @Test
    void verifySucceedsForACorrectVerifierAndChallengePair() {
        String verifier = "a".repeat(50);
        String challenge = Pkce.challengeFromVerifier(verifier);

        assertThat(Pkce.verify(verifier, challenge)).isTrue();
    }

    @Test
    void verifyFailsForAWrongVerifier() {
        String correctVerifier = "a".repeat(50);
        String wrongVerifier = "b".repeat(50);
        String challenge = Pkce.challengeFromVerifier(correctVerifier);

        assertThat(Pkce.verify(wrongVerifier, challenge)).isFalse();
    }

    @Test
    void verifierOfFortyTwoCharactersIsRejectedAsTooShort() {
        String tooShort = "a".repeat(42);

        assertThat(Pkce.verify(tooShort, Pkce.challengeFromVerifier(tooShort))).isFalse();
    }

    @Test
    void verifierOfFortyThreeCharactersIsAccepted() {
        String minimumLength = "a".repeat(43);

        assertThat(Pkce.verify(minimumLength, Pkce.challengeFromVerifier(minimumLength))).isTrue();
    }

    @Test
    void verifierOfOneHundredTwentyEightCharactersIsAccepted() {
        String maximumLength = "a".repeat(128);

        assertThat(Pkce.verify(maximumLength, Pkce.challengeFromVerifier(maximumLength))).isTrue();
    }

    @Test
    void verifierOfOneHundredTwentyNineCharactersIsRejectedAsTooLong() {
        String tooLong = "a".repeat(129);

        assertThat(Pkce.verify(tooLong, Pkce.challengeFromVerifier(tooLong))).isFalse();
    }

    @Test
    void nullVerifierReturnsFalseInsteadOfThrowing() {
        assertThat(Pkce.verify(null, RFC_CHALLENGE)).isFalse();
    }

    @Test
    void nullExpectedChallengeReturnsFalseInsteadOfThrowing() {
        assertThat(Pkce.verify(RFC_VERIFIER, null)).isFalse();
    }
}
