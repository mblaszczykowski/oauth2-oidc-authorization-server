package com.oauthserver.jwt;

/**
 * Szyfrowanie prywatnych kluczy podpisujących "at rest" w Postgresie (rotacja kluczy bez przestoju). W tym
 * projekcie to AES-256-GCM z kluczem (KEK) z ENV/konfiguracji — świadome uproszczenie na
 * potrzeby portfolio. W produkcji: KMS/Vault/HSM (patrz README "What I'd do differently").
 */
public interface KeyEncryptionService {
    byte[] encrypt(byte[] plaintext);

    byte[] decrypt(byte[] ciphertext);
}
