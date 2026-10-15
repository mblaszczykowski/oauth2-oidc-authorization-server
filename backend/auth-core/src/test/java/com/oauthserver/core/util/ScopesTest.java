package com.oauthserver.core.util;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Set;
import org.junit.jupiter.api.Test;

class ScopesTest {

  @Test
  void parseSplitsOnWhitespaceAndPreservesFirstAppearanceOrder() {
    assertThat(Scopes.parse("openid profile email")).containsExactly("openid", "profile", "email");
  }

  @Test
  void serializeJoinsWithASingleSpaceInIterationOrder() {
    assertThat(Scopes.serialize(Scopes.parse("profile openid email")))
        .isEqualTo("profile openid email");
  }

  @Test
  void parseThenSerializeRoundTripsAGivenScopeString() {
    String original = "openid profile offline_access";

    assertThat(Scopes.serialize(Scopes.parse(original))).isEqualTo(original);
  }

  @Test
  void parseCollapsesRunsOfWhitespaceAndTrimsTheEnds() {
    assertThat(Scopes.parse("  openid    profile  ")).containsExactly("openid", "profile");
  }

  @Test
  void parseOfNullReturnsAnEmptySet() {
    assertThat(Scopes.parse(null)).isEmpty();
  }

  @Test
  void parseOfAnEmptyOrBlankStringReturnsAnEmptySet() {
    assertThat(Scopes.parse("")).isEmpty();
    assertThat(Scopes.parse("   ")).isEmpty();
  }

  @Test
  void parseDeduplicatesRepeatedScopeValues() {
    assertThat(Scopes.parse("openid openid profile openid")).containsExactly("openid", "profile");
  }

  @Test
  void serializeOfAnEmptySetReturnsAnEmptyString() {
    assertThat(Scopes.serialize(Set.of())).isEmpty();
  }

  @Test
  void invalidScopeTokensCannotChangeMeaningWhenSerialized() {
    for (String scope :
        new String[] {"two scopes", "quoted\"", "back\\slash", "email\tprofile", "ą"}) {
      assertThat(Scopes.isValidToken(scope)).isFalse();
      org.assertj.core.api.Assertions.assertThatThrownBy(() -> Scopes.serialize(Set.of(scope)))
          .isInstanceOf(IllegalArgumentException.class);
    }
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> Scopes.parse("email\tprofile"))
        .isInstanceOf(com.oauthserver.core.exception.OAuthException.class);
  }
}
