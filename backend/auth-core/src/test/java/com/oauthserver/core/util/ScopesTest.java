package com.oauthserver.core.util;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class ScopesTest {

    @Test
    void parseSplitsOnWhitespaceAndPreservesFirstAppearanceOrder() {
        assertThat(Scopes.parse("openid profile email")).containsExactly("openid", "profile", "email");
    }

    @Test
    void serializeJoinsWithASingleSpaceInIterationOrder() {
        assertThat(Scopes.serialize(Scopes.parse("profile openid email"))).isEqualTo("profile openid email");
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
}
