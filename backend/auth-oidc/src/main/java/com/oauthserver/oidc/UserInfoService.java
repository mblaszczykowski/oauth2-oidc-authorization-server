package com.oauthserver.oidc;

import com.oauthserver.core.model.User;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** OIDC Core 1.0 §5.3 — /userinfo. Zwraca claimy zależnie od scope przyznanego access tokenowi
 *  (weryfikowanego przez wołającego z auth-web na podstawie claimu "scope" z JWT). */
public final class UserInfoService {

    public Map<String, Object> claims(User user, Set<String> scope) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", user.id().toString());
        if (scope.contains("profile")) {
            claims.put("preferred_username", user.username());
        }
        if (scope.contains("email")) {
            claims.put("email", user.email());
            claims.put("email_verified", user.emailVerified());
        }
        return claims;
    }
}
