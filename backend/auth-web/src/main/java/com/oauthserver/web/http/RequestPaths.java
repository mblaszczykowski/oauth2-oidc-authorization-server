package com.oauthserver.web.http;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.util.UrlPathHelper;

/**
 * The one place that answers "which path is this request for?".
 * <p>
 * {@code HttpServletRequest.getRequestURI()} returns the RAW, undecoded request line, while
 * Spring MVC routes on the DECODED path. Every filter that made a security decision by
 * comparing {@code getRequestURI()} against a literal was therefore looking at a different
 * string than the router: {@code GET /%61dmin/clients} ({@code %61} = {@code a}) does not start
 * with {@code "/admin/"}, so {@code AdminApiKeyFilter} skipped itself — and then Spring MVC
 * decoded the path and handed the request to {@code AdminClientsController} with no API key
 * checked at all. The same trick skipped rate limiting on {@code /%74oken}.
 * <p>
 * Three filters had three hand-rolled copies of that comparison, so the bug had to be found
 * three times. They now all ask this class instead.
 */
public final class RequestPaths {

    private RequestPaths() {
    }

    /** Decoded and normalized, i.e. the path Spring MVC will actually match a handler against. */
    public static String of(HttpServletRequest request) {
        return UrlPathHelper.defaultInstance.getPathWithinApplication(request);
    }

    /**
     * {@code true} when the request targets {@code prefix} or anything beneath it. Both
     * {@code /admin} and {@code /admin/clients} match a prefix of {@code "/admin"} — a bare
     * {@code startsWith("/admin/")} would let a future {@code @RequestMapping("/admin")} slip
     * past unauthenticated.
     */
    public static boolean isUnder(HttpServletRequest request, String prefix) {
        String path = of(request);
        return path.equals(prefix) || path.startsWith(prefix + "/");
    }
}
