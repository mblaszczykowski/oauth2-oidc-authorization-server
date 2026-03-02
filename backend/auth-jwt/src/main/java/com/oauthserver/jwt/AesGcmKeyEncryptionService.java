package com.oauthserver.jwt;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

public final class AesGcmKeyEncryptionService implements KeyEncryptionService {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;

    private final SecretKeySpec kek;
    private final SecureRandom secureRandom = new SecureRandom();

    public AesGcmKeyEncryptionService(byte[] kekBytes) {
        if (kekBytes.length != 32) {
            throw new IllegalArgumentException("Klucz szyfrujący (KEK) musi mieć 32 bajty (AES-256), ma: " + kekBytes.length);
        }
        this.kek = new SecretKeySpec(kekBytes, "AES");
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        try {
            byte[] iv = new byte[IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, kek, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext);

            byte[] result = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, result, 0, iv.length);
            System.arraycopy(ciphertext, 0, result, iv.length, ciphertext.length);
            return result;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Szyfrowanie klucza podpisującego nie powiodło się", e);
        }
    }

    @Override
    public byte[] decrypt(byte[] blob) {
        try {
            // Arrays.copyOfRange dopuszcza `to > length` i po cichu dopełnia zerami, ale
            // DRUGIE wywołanie (from > length) rzuca IllegalArgumentException — czyli NIE
            // GeneralSecurityException, więc leciało poza catch jako surowe 500 zamiast
            // "nie udało się odszyfrować".
            if (blob == null || blob.length < IV_LENGTH_BYTES + TAG_LENGTH_BITS / 8) {
                throw new IllegalStateException("Zaszyfrowany klucz jest za krótki, żeby był poprawny");
            }
            byte[] iv = Arrays.copyOfRange(blob, 0, IV_LENGTH_BYTES);
            byte[] ciphertext = Arrays.copyOfRange(blob, IV_LENGTH_BYTES, blob.length);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, kek, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Odszyfrowanie klucza podpisującego nie powiodło się", e);
        }
    }
}
