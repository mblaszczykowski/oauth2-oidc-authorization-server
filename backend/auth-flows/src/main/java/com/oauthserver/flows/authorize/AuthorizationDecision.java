package com.oauthserver.flows.authorize;

public record AuthorizationDecision(String rawCode, String state) {}
