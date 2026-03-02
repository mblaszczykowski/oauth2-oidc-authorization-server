package com.oauthserver.web.config;

/**
 * Minimalny, zależny wyłącznie od JDK renderer HTML dla /login i /consent — świadomie
 * prowizoryczny: docelowa, "ładna" wersja tych ekranów to React (apps/console), to tutaj
 * istnieje po to, żeby cały flow dało się przejść end-to-end zanim frontend powstanie.
 */
public final class SimplePage {

    private SimplePage() {
    }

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
                """.formatted(title, bodyHtml);
    }
}
