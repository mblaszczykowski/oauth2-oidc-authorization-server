package com.oauthserver.core.port;

public interface SecretVerifier {
  boolean matches(String rawSecret, String encodedHash);

  String encode(String rawSecret);
}
