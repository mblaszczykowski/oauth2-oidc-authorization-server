package com.oauthserver.web.view;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Jedyne miejsce budujące redirect z powrotem do klienta OAuth. Wcześniej istniały trzy kopie
 * tej logiki o trzech różnych poziomach poprawności, co samo w sobie wyprodukowało dwa błędy:
 * <ul>
 *   <li>ścieżka sukcesu w /consent nie enkodowała wcale — {@code state} zawierający spację lub
 *       cudzysłów (oba dozwolone przez RFC 6749 §A.5: {@code VSCHAR = %x20-7E}) wywracał
 *       {@code URI.create()} 500-tką, i to JUŻ PO zapisaniu kodu i skasowaniu sesji, więc
 *       użytkownik nie mógł nawet ponowić;</li>
 *   <li>ścieżki błędu wołały {@code .encode()} na całym URI, co podwójnie enkodowało
 *       zarejestrowany redirect_uri zawierający procenty ({@code %20} → {@code %2520}).</li>
 * </ul>
 * Poprawny kształt to: zenkoduj każdą <em>wartość</em> osobno, a bazowy URI zostaw nietknięty
 * ({@code build(true)} = "komponenty są już zenkodowane").
 */
public final class RedirectResponses {

    private RedirectResponses() {
    }

    public static ResponseEntity<Void> found(String baseUri, Map<String, String> params) {
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(baseUri);
        params.forEach((name, value) -> {
            if (value != null) {
                builder.queryParam(name, UriUtils.encode(value, StandardCharsets.UTF_8));
            }
        });
        URI location = builder.build(true).toUri();
        return ResponseEntity.status(HttpStatus.FOUND).location(location).build();
    }

    /** Wygodny wariant zachowujący kolejność parametrów (code/error przed state). */
    public static ResponseEntity<Void> found(String baseUri, String name1, String value1,
                                              String name2, String value2) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put(name1, value1);
        params.put(name2, value2);
        return found(baseUri, params);
    }
}
