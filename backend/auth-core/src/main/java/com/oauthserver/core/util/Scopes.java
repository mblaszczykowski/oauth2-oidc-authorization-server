package com.oauthserver.core.util;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

/** RFC 6749 §3.3: scope to lista wartości rozdzielonych spacją. */
public final class Scopes {

    private Scopes() {
    }

    public static Set<String> parse(String rawScope) {
        if (rawScope == null || rawScope.isBlank()) {
            return Set.of();
        }
        return new LinkedHashSet<>(Arrays.asList(rawScope.trim().split("\\s+")));
    }

    public static String serialize(Set<String> scope) {
        return String.join(" ", scope);
    }
}
