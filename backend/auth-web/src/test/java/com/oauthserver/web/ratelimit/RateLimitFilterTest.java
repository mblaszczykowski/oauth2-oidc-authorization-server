package com.oauthserver.web.ratelimit;

import static org.assertj.core.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;

class RateLimitFilterTest {
  private int call(RateLimitFilter filter, String ip, String method, String grant)
      throws Exception {
    var request = new MockHttpServletRequest(method, "/token");
    request.setRemoteAddr(ip);
    request.addParameter("client_id", "public-client");
    if (grant != null) request.addParameter("grant_type", grant);
    var response = new MockHttpServletResponse();
    filter.doFilter(request, response, (req, res) -> {});
    return response.getStatus();
  }

  @Test
  void oneSourceCannotExhaustAnotherSourcesPublicClientBudget() throws Exception {
    var filter = new RateLimitFilter(new InMemoryBucketStore());
    for (int i = 0; i < 31; i++) call(filter, "source-one", "POST", null);
    assertThat(call(filter, "source-one", "POST", null)).isEqualTo(429);
    assertThat(call(filter, "source-two", "POST", null)).isEqualTo(200);
  }

  @Test
  void allowsConcurrentDevicePollingAndDoesNotCountPreflight() throws Exception {
    var filter = new RateLimitFilter(new InMemoryBucketStore());
    for (int i = 0; i < 100; i++)
      assertThat(call(filter, "shared-nat", "OPTIONS", null)).isEqualTo(200);
    for (int i = 0; i < 36; i++)
      assertThat(call(filter, "shared-nat", "POST", "urn:ietf:params:oauth:grant-type:device_code"))
          .isEqualTo(200);
    assertThat(call(filter, "shared-nat", "POST", "refresh_token")).isEqualTo(200);
  }
}
