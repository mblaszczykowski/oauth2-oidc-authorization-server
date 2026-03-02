package com.oauthserver.web.view;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/**
 * Minimalny, zależny wyłącznie od JDK renderer HTML dla /login i /consent — świadomie
 * prowizoryczny: docelowa, "ładna" wersja tych ekranów to React (apps/console), to tutaj
 * istnieje po to, żeby cały flow dało się przejść end-to-end zanim frontend powstanie.
 * <p>
 * KAŻDA wartość niebędąca literałem w kodzie musi przejść przez {@link #esc(String)}. Ekran
 * zgody renderuje {@code client.name()} i nazwy scope'ów pochodzące z rejestracji klienta —
 * bez escapowania jest to stored XSS na stronie, która trzyma token CSRF i formularz wydający
 * authorization code, czyli najgorszym możliwym miejscu (znalezione przy audycie).
 */
public final class SimplePage {

    private SimplePage() {
    }

    /** Escapowanie HTML wystarczające dla kontekstu tekstowego i atrybutów w cudzysłowie. */
    public static String esc(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    /** Gotowa odpowiedź błędu z przypiętym content-type — cztery kontrolery renderowały
     *  wcześniej cztery różne warianty tej samej strony, część bez wymuszonego typu. */
    public static ResponseEntity<String> error(HttpStatus status, String title, String heading, String detail) {
        String body = "<h1>" + esc(heading) + "</h1>"
                + (detail == null ? "" : "<p>" + esc(detail) + "</p>");
        return ResponseEntity.status(status)
                .contentType(MediaType.TEXT_HTML)
                .body(wrap(title, body));
    }

    public static ResponseEntity<String> sessionExpired() {
        return error(HttpStatus.BAD_REQUEST, "Błąd", "Sesja wygasła",
                "Zacznij od nowa od aplikacji klienckiej.");
    }

    /** {@code bodyHtml} musi już być bezpiecznym HTML-em — wołający odpowiada za escapowanie
     *  wartości, które w nim osadza. {@code title} jest escapowany tutaj. */
    public static String wrap(String title, String bodyHtml) {
        return """
                <!doctype html>
                <html lang="pl">
                <head>
                    <meta charset="utf-8">
                    <title>%s</title>
                    <style>
                        body { font-family: -apple-system, sans-serif; max-width: 420px; margin: 80px auto; color: #1a1a1a; }
                        h1 { font-size: 1.4rem; }
                        input { display: block; width: 100%%; padding: 8px; margin: 8px 0 16px; box-sizing: border-box; }
                        button { padding: 10px 16px; background: #111; color: #fff; border: none; border-radius: 6px; cursor: pointer; }
                        .error { color: #c0392b; margin-bottom: 12px; }
                        .scope-list { margin: 16px 0; padding-left: 20px; }
                        .actions { display: flex; gap: 8px; }
                        .deny { background: #eee; color: #111; }
                    </style>
                </head>
                <body>
                %s
                </body>
                </html>
                """.formatted(esc(title), bodyHtml);
    }
}
