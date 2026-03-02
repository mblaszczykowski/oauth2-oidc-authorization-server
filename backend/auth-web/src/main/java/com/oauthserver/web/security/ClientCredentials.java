package com.oauthserver.web.security;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Rozwiązanie danych uwierzytelniających klienta z requestu na /token, /token/introspect
 * i /token/revoke — RFC 6749 §2.3.1 (client_secret_basic) z fallbackiem na client_secret_post.
 * <p>
 * Wcześniej ten sam blok (parse Basic + ternary na parametry formularza) był skopiowany w
 * trzech kontrolerach, przez co każda poprawka — form-decoding poniżej, a także powiązanie
 * tokena z wołającym — wymagała edycji trzech miejsc i w praktyce była robiona w jednym.
 */
public record ClientCredentials(String clientId, String clientSecret) {

    public static ClientCredentials resolve(String authorizationHeader, String clientIdParam, String clientSecretParam) {
        ClientCredentials basic = parseBasic(authorizationHeader);
        return basic != null ? basic : new ClientCredentials(clientIdParam, clientSecretParam);
    }

    /** @return {@code null} gdy nagłówek nieobecny albo niepoprawny. */
    public static ClientCredentials parseBasic(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.regionMatches(true, 0, "Basic ", 0, 6)) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(authorizationHeader.substring(6).trim());
            String decodedStr = new String(decoded, StandardCharsets.UTF_8);
            int separator = decodedStr.indexOf(':');
            if (separator < 0) {
                return null;
            }
            // RFC 6749 §2.3.1: obie połówki są zakodowane algorytmem
            // application/x-www-form-urlencoded PRZED base64, więc muszą zostać zdekodowane.
            // Bez tego klient, którego sekret zawiera '+', '%' albo spację, uwierzytelnia się
            // poprawnie wobec zgodnego serwera, a tutaj dostaje invalid_client.
            return new ClientCredentials(
                    formDecode(decodedStr.substring(0, separator)),
                    formDecode(decodedStr.substring(separator + 1)));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String formDecode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
