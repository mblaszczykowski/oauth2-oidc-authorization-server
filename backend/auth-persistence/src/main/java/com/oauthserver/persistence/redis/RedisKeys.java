package com.oauthserver.persistence.redis;

/**
 * Wspólny prefiks przestrzeni nazw dla wszystkich kluczy w Valkey.
 * <p>
 * Bez niego klucze nazywały się po prostu {@code authz_session:*}, {@code revoked_jti:*} i
 * {@code login_attempts:*}. Jedna instancja Valkey współdzielona między środowiskami (albo
 * z inną aplikacją) po cichu mieszałaby sesje ORAZ blacklistę tokenów — czyli dane, dla
 * których pomyłka między środowiskami jest incydentem bezpieczeństwa, a nie niedogodnością.
 */
final class RedisKeys {

    private RedisKeys() {
    }

    static String prefix(String namespace) {
        return "oauth:" + namespace + ":";
    }
}
