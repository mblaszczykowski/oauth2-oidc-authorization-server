package com.oauthserver.jwt;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Klasa chroniąca WSZYSTKIE klucze prywatne w bazie nie miała żadnego testu. */
class AesGcmKeyEncryptionServiceTest {

    private static byte[] randomKek(int length) {
        byte[] kek = new byte[length];
        new SecureRandom().nextBytes(kek);
        return kek;
    }

    private final AesGcmKeyEncryptionService service = new AesGcmKeyEncryptionService(randomKek(32));

    @Test
    void roundTripsPlaintext() {
        byte[] plaintext = "prywatny materiał klucza".getBytes(StandardCharsets.UTF_8);

        assertThat(service.decrypt(service.encrypt(plaintext))).isEqualTo(plaintext);
    }

    @Test
    void producesDifferentCiphertextForTheSamePlaintext() {
        byte[] plaintext = "ten sam tekst jawny".getBytes(StandardCharsets.UTF_8);

        // Losowy IV na KAŻDE szyfrowanie. Powtórzony ciphertext oznaczałby powtórzony IV,
        // co przy GCM jest katastrofą (utrata poufności ORAZ możliwość podrobienia tagu).
        assertThat(service.encrypt(plaintext)).isNotEqualTo(service.encrypt(plaintext));
    }

    @Test
    void rejectsTamperedCiphertext() {
        byte[] blob = service.encrypt("materiał klucza".getBytes(StandardCharsets.UTF_8));
        blob[blob.length - 1] ^= 0x01;

        assertThatThrownBy(() -> service.decrypt(blob)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rejectsCiphertextFromADifferentKek() {
        byte[] blob = service.encrypt("materiał klucza".getBytes(StandardCharsets.UTF_8));

        assertThatThrownBy(() -> new AesGcmKeyEncryptionService(randomKek(32)).decrypt(blob))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rejectsATruncatedBlobWithoutLeakingAnUnwrappedException() {
        // Zbyt krótki blob leciał wcześniej IllegalArgumentException z Arrays.copyOfRange,
        // czyli POZA blokiem catch — surowe 500 zamiast "nie udało się odszyfrować".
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
                .as("IV musi być losowy na każde szyfrowanie")
                .isNotEqualTo(Arrays.copyOfRange(second, 0, 12));
    }
}
