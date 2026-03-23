package com.oauthserver.persistence.redis;

final class RedisKeys {

  private RedisKeys() {}

  static String prefix(String namespace) {
    return "oauth:" + namespace + ":";
  }
}
