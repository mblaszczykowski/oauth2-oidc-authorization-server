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
                + (detail == null ? "" : "<p class=\"subtitle\">" + esc(detail) + "</p>");
        return ResponseEntity.status(status)
                .contentType(MediaType.TEXT_HTML)
                .body(wrap(title, body));
    }

    public static ResponseEntity<String> sessionExpired() {
        return error(HttpStatus.BAD_REQUEST, "Error", "Session expired",
                "Start over from the client application.");
    }

    /**
     * Hand-authored to match the console's own palette (slate/indigo, {@code prefers-color-scheme}
     * dark mode) without pulling in Tailwind or any build step — this page is plain, unbuilt HTML
     * served straight from the JAR. {@code style-src 'unsafe-inline'} in {@code WebSecurityConfig}
     * is what allows this block to render at all; there is deliberately no {@code script-src}.
     */
    private static final String CSS = """
            * { box-sizing: border-box; }
            body {
                margin: 0; min-height: 100vh; display: flex; flex-direction: column;
                align-items: center; justify-content: center; gap: 2rem; padding: 1.5rem;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif;
                background: #f8fafc; color: #0f172a;
            }
            @media (prefers-color-scheme: dark) { body { background: #020617; color: #f1f5f9; } }
            .brand { display: flex; align-items: center; gap: 0.75rem; }
            .brand-name { font-weight: 600; font-size: 1.25rem; }
            .brand-mark, .client-mark {
                display: flex; align-items: center; justify-content: center;
                width: 2.5rem; height: 2.5rem; border-radius: 0.5rem;
                background: #4f46e5; color: #fff; font-weight: 700; font-size: 1.125rem;
            }
            .client-mark { margin-bottom: 1rem; }
            .card {
                width: 100%; max-width: 24rem; background: #fff; border: 1px solid #e2e8f0;
                border-radius: 1rem; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04); padding: 2rem;
            }
            @media (prefers-color-scheme: dark) { .card { background: #0f172a; border-color: #1e293b; } }
            h1 { font-size: 1.125rem; font-weight: 600; margin: 0 0 0.375rem; }
            .subtitle { font-size: 0.875rem; color: #64748b; margin: 0 0 1.5rem; line-height: 1.5; }
            @media (prefers-color-scheme: dark) { .subtitle { color: #94a3b8; } }
            label { display: block; font-size: 0.8125rem; font-weight: 500; margin-bottom: 0.375rem; }
            input[type="text"], input[type="password"] {
                display: block; width: 100%; padding: 0.625rem 0.75rem; margin-bottom: 1.125rem;
                border: 1px solid #cbd5e1; border-radius: 0.5rem; font-size: 0.9375rem;
                background: #fff; color: #0f172a;
            }
            @media (prefers-color-scheme: dark) {
                input[type="text"], input[type="password"] { background: #1e293b; border-color: #334155; color: #f1f5f9; }
            }
            input:focus { outline: 2px solid #6366f1; outline-offset: 1px; border-color: #6366f1; }
            button {
                display: inline-flex; align-items: center; justify-content: center; width: 100%;
                padding: 0.625rem 1rem; border: none; border-radius: 0.5rem; font-size: 0.875rem;
                font-weight: 500; cursor: pointer; background: #4f46e5; color: #fff;
                transition: background-color 0.15s;
            }
            button:hover { background: #4338ca; }
            .actions { display: flex; gap: 0.75rem; }
            .actions button { flex: 1; }
            button.deny { background: transparent; border: 1px solid #cbd5e1; color: #0f172a; }
            @media (prefers-color-scheme: dark) { button.deny { border-color: #334155; color: #f1f5f9; } }
            button.deny:hover { background: #f1f5f9; }
            @media (prefers-color-scheme: dark) { button.deny:hover { background: #1e293b; } }
            .error {
                font-size: 0.8125rem; color: #dc2626; background: #fef2f2; border: 1px solid #fecaca;
                border-radius: 0.5rem; padding: 0.625rem 0.75rem; margin-bottom: 1.125rem;
            }
            @media (prefers-color-scheme: dark) {
                .error { color: #f87171; background: rgba(127, 29, 29, 0.3); border-color: #7f1d1d; }
            }
            .scope-list { list-style: none; margin: 0 0 1.5rem; padding: 0; display: flex; flex-direction: column; gap: 0.625rem; }
            .scope-list li { display: flex; align-items: flex-start; gap: 0.5rem; font-size: 0.875rem; color: #334155; }
            @media (prefers-color-scheme: dark) { .scope-list li { color: #cbd5e1; } }
            .scope-list li::before { content: "\\2713"; color: #4f46e5; font-weight: 700; flex-shrink: 0; }
            """;

    /** {@code bodyHtml} must already be safe HTML — the caller is responsible for escaping any
     *  values embedded in it. {@code title} is escaped here. */
    public static String wrap(String title, String bodyHtml) {
        return """
                <!doctype html>
                <html lang="en">
                <head>
                    <meta charset="utf-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1">
                    <title>%s</title>
                    <style>%s</style>
                </head>
                <body>
                    <div class="brand">
                        <span class="brand-mark">M</span>
                        <span class="brand-name">MyAuth</span>
                    </div>
                    <div class="card">
                    %s
                    </div>
                </body>
                </html>
                """.formatted(esc(title), CSS, bodyHtml);
    }
}
