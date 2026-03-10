package com.oauthserver.jwt;

/**
 * Encrypts private signing keys "at rest" in Postgres (zero-downtime key rotation). In this
 * project that's AES-256-GCM with a key-encryption-key (KEK) from ENV/config — a deliberate
 * simplification for portfolio purposes. In production: KMS/Vault/HSM (see README "What I'd
 * do differently").
 */
public interface KeyEncryptionService {
    byte[] encrypt(byte[] plaintext);

    byte[] decrypt(byte[] ciphertext);
}
