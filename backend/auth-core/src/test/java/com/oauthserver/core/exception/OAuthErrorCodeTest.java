package com.oauthserver.core.exception;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class OAuthErrorCodeTest {

    @Test
    void invalidRequestMapsToItsRfc6749WireValueAndFourHundredStatus() {
        assertThat(OAuthErrorCode.INVALID_REQUEST.wireValue()).isEqualTo("invalid_request");
        assertThat(OAuthErrorCode.INVALID_REQUEST.defaultHttpStatus()).isEqualTo(400);
    }

    @Test
    void invalidClientMapsToItsRfc6749WireValueAndFourHundredOneStatus() {
        assertThat(OAuthErrorCode.INVALID_CLIENT.wireValue()).isEqualTo("invalid_client");
        assertThat(OAuthErrorCode.INVALID_CLIENT.defaultHttpStatus()).isEqualTo(401);
    }

    @Test
    void invalidGrantMapsToItsRfc6749WireValueAndFourHundredStatus() {
        assertThat(OAuthErrorCode.INVALID_GRANT.wireValue()).isEqualTo("invalid_grant");
        assertThat(OAuthErrorCode.INVALID_GRANT.defaultHttpStatus()).isEqualTo(400);
    }

    @Test
    void invalidScopeMapsToItsRfc6749WireValueAndFourHundredStatus() {
        assertThat(OAuthErrorCode.INVALID_SCOPE.wireValue()).isEqualTo("invalid_scope");
        assertThat(OAuthErrorCode.INVALID_SCOPE.defaultHttpStatus()).isEqualTo(400);
    }

    @Test
    void unauthorizedClientMapsToItsRfc6749WireValueAndFourHundredStatus() {
        assertThat(OAuthErrorCode.UNAUTHORIZED_CLIENT.wireValue()).isEqualTo("unauthorized_client");
        assertThat(OAuthErrorCode.UNAUTHORIZED_CLIENT.defaultHttpStatus()).isEqualTo(400);
    }

    @Test
    void unsupportedGrantTypeMapsToItsRfc6749WireValueAndFourHundredStatus() {
        assertThat(OAuthErrorCode.UNSUPPORTED_GRANT_TYPE.wireValue()).isEqualTo("unsupported_grant_type");
        assertThat(OAuthErrorCode.UNSUPPORTED_GRANT_TYPE.defaultHttpStatus()).isEqualTo(400);
    }

    @Test
    void unsupportedResponseTypeMapsToItsRfc6749WireValueAndFourHundredStatus() {
        assertThat(OAuthErrorCode.UNSUPPORTED_RESPONSE_TYPE.wireValue()).isEqualTo("unsupported_response_type");
        assertThat(OAuthErrorCode.UNSUPPORTED_RESPONSE_TYPE.defaultHttpStatus()).isEqualTo(400);
    }

    @Test
    void accessDeniedMapsToItsRfc6749WireValueAndFourHundredStatus() {
        assertThat(OAuthErrorCode.ACCESS_DENIED.wireValue()).isEqualTo("access_denied");
        assertThat(OAuthErrorCode.ACCESS_DENIED.defaultHttpStatus()).isEqualTo(400);
    }

    @Test
    void serverErrorMapsToItsRfc6749WireValueAndFiveHundredStatus() {
        assertThat(OAuthErrorCode.SERVER_ERROR.wireValue()).isEqualTo("server_error");
        assertThat(OAuthErrorCode.SERVER_ERROR.defaultHttpStatus()).isEqualTo(500);
    }

    @Test
    void temporarilyUnavailableMapsToItsRfc6749WireValueAndFiveHundredThreeStatus() {
        assertThat(OAuthErrorCode.TEMPORARILY_UNAVAILABLE.wireValue()).isEqualTo("temporarily_unavailable");
        assertThat(OAuthErrorCode.TEMPORARILY_UNAVAILABLE.defaultHttpStatus()).isEqualTo(503);
    }

    @Test
    void invalidTokenMapsToItsRfc6750WireValueAndFourHundredOneStatus() {
        assertThat(OAuthErrorCode.INVALID_TOKEN.wireValue()).isEqualTo("invalid_token");
        assertThat(OAuthErrorCode.INVALID_TOKEN.defaultHttpStatus()).isEqualTo(401);
    }

    @Test
    void invalidDpopProofMapsToItsRfc9449WireValueAndBadRequest() {
        assertThat(OAuthErrorCode.INVALID_DPOP_PROOF.wireValue()).isEqualTo("invalid_dpop_proof");
        assertThat(OAuthErrorCode.INVALID_DPOP_PROOF.defaultHttpStatus()).isEqualTo(400);
    }
}
