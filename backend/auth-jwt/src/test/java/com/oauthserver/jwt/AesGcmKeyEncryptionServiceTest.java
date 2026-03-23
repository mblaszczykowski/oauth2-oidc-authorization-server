package com.oauthserver.jwt;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The class protecting EVERY private key in the store had no test at all. */
class AesGcmKeyEncryptionServiceTest {

    private static byte[] randomKek(int length) {
        byte[] kek = new byte[length];
        new SecureRandom().nextBytes(kek);
        return kek;
    }

    private final AesGcmKeyEncryptionService service = new AesGcmKeyEncryptionService(randomKek(32));

    @Test
    void roundTripsPlaintext() {
        byte[] plaintext = "private key material".getBytes(StandardCharsets.UTF_8);

        assertThat(service.decrypt(service.encrypt(plaintext))).isEqualTo(plaintext);
    }

    @Test
    void producesDifferentCiphertextForTheSamePlaintext() {
        byte[] plaintext = "the same plaintext".getBytes(StandardCharsets.UTF_8);

        // A random IV on EVERY encryption. A repeated ciphertext would mean a repeated IV,
        // which under GCM is catastrophic (loss of confidentiality AND a forgeable tag).
        assertThat(service.encrypt(plaintext)).isNotEqualTo(service.encrypt(plaintext));
    }

    @Test
    void rejectsTamperedCiphertext() {
        byte[] blob = service.encrypt("key material".getBytes(StandardCharsets.UTF_8));
        blob[blob.length - 1] ^= 0x01;

        assertThatThrownBy(() -> service.decrypt(blob)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rejectsCiphertextFromADifferentKek() {
        byte[] blob = service.encrypt("key material".getBytes(StandardCharsets.UTF_8));

        assertThatThrownBy(() -> new AesGcmKeyEncryptionService(randomKek(32)).decrypt(blob))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rejectsATruncatedBlobWithoutLeakingAnUnwrappedException() {
        // A too-short blob would make the second Arrays.copyOfRange throw
        // IllegalArgumentException, which the catch block doesn't cover — the service checks
        // the length up front instead, so this fails as "failed to decrypt", not a raw 500.
        assertThatThrownBy(() -> service.decrypt(new byte[]{1, 2, 3}))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> service.decrypt(new byte[0]))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rejectsAKekOfTheWrongLength() {
        assertThatThrownBy(() -> new AesGcmKeyEncryptionService(randomKek(16)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void prependsAFreshTwelveByteIv() {
        byte[] plaintext = "abc".getBytes(StandardCharsets.UTF_8);

        byte[] first = service.encrypt(plaintext);
        byte[] second = service.encrypt(plaintext);

        assertThat(Arrays.copyOfRange(first, 0, 12))
                .as("the IV must be random on every encryption")
                .isNotEqualTo(Arrays.copyOfRange(second, 0, 12));
    }
}
