package com.oauthserver.core.crypto;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class HashesTest {

    @Test
    void sha256HexMatchesTheKnownVectorForAbc() {
        // NIST/FIPS 180-4 example message digest.
        assertThat(Hashes.sha256Hex("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void sha256HexIsStableAndDeterministicForTheSameInput() {
        String raw = "some-authorization-code-value";

        assertThat(Hashes.sha256Hex(raw)).isEqualTo(Hashes.sha256Hex(raw));
    }

    @Test
    void sha256HexDiffersForDifferentInputs() {
        assertThat(Hashes.sha256Hex("value-one")).isNotEqualTo(Hashes.sha256Hex("value-two"));
    }

    @Test
    void hmacSha256HexDiffersForDifferentPeppersWithTheSameInput() {
        String rawToken = "some-refresh-token-value";

        String hashedWithPepperOne = Hashes.hmacSha256Hex("pepper-one", rawToken);
        String hashedWithPepperTwo = Hashes.hmacSha256Hex("pepper-two", rawToken);

        assertThat(hashedWithPepperOne).isNotEqualTo(hashedWithPepperTwo);
    }

    @Test
    void hmacSha256HexIsStableAndDeterministicForTheSamePepperAndInput() {
        String rawToken = "some-refresh-token-value";

        assertThat(Hashes.hmacSha256Hex("pepper", rawToken))
                .isEqualTo(Hashes.hmacSha256Hex("pepper", rawToken));
    }

    @Test
    void randomTokenProducesTheDocumentedFortyThreeCharacterLength() {
        // 32 raw bytes (256 bits), base64url-encoded without padding.
        assertThat(Hashes.randomToken()).hasSize(43);
    }

    @Test
    void twoCallsToRandomTokenProduceDifferentValues() {
        assertThat(Hashes.randomToken()).isNotEqualTo(Hashes.randomToken());
    }
}
