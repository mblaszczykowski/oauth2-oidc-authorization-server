package com.oauthserver.web.http;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.util.UrlPathHelper;

public final class RequestPaths {

  private RequestPaths() {}

  public static String of(HttpServletRequest request) {
    return UrlPathHelper.defaultInstance.getPathWithinApplication(request);
  }

  public static boolean isUnder(HttpServletRequest request, String prefix) {
    String path = of(request);
    return path.equals(prefix) || path.startsWith(prefix + "/");
  }
}
