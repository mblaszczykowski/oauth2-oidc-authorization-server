package com.oauthserver.web.view;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/**
 * A minimal, JDK-only HTML renderer for /login and /consent — deliberately a stopgap: the
 * intended, polished version of these screens is React (apps/console); this exists so the whole
 * flow can be walked end-to-end before the frontend exists.
 * <p>
 * EVERY value that isn't a literal in the code must go through {@link #esc(String)}. The
 * consent screen renders {@code client.name()} and scope names coming from the client
 * registration — without escaping, that's stored XSS on the very page holding the CSRF token
 * and the form that issues the authorization code, i.e. the worst possible place for it (found
 * during audit).
 */
public final class SimplePage {

    private SimplePage() {
    }

    /** HTML escaping sufficient for text content and quoted attribute contexts. */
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

    /** A ready-made error response with the content-type pinned — four controllers used to
     *  render four different variants of the same page, some without a forced type. */
    public static ResponseEntity<String> error(HttpStatus status, String title, String heading, String detail) {
        String body = "<h1>" + esc(heading) + "</h1>"
                + (detail == null ? "" : "<p>" + esc(detail) + "</p>");
        return ResponseEntity.status(status)
                .contentType(MediaType.TEXT_HTML)
                .body(wrap(title, body));
    }

    public static ResponseEntity<String> sessionExpired() {
        return error(HttpStatus.BAD_REQUEST, "Error", "Session expired",
                "Start over from the client application.");
    }

    /** {@code bodyHtml} must already be safe HTML — the caller is responsible for escaping any
     *  values embedded in it. {@code title} is escaped here. */
    public static String wrap(String title, String bodyHtml) {
        return """
                <!doctype html>
                <html lang="en">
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
