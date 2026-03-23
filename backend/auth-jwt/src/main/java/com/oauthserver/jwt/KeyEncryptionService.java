package com.oauthserver.jwt;

public interface KeyEncryptionService {
  byte[] encrypt(byte[] plaintext);

  byte[] decrypt(byte[] ciphertext);
}
