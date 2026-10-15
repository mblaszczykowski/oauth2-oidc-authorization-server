package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record AuthorizationSession(
    String id,
    String clientId,
    String redirectUri,
    Set<String> requestedScope,
    String state,
    String codeChallenge,
    CodeChallengeMethod codeChallengeMethod,
    String nonce,
    UUID userId,
    Instant authenticatedAt,
    Instant createdAt,
    Instant expiresAt,
    String browserBindingHash,
    boolean forceConsent) {

  public AuthorizationSession(
      String id,
      String clientId,
      String redirectUri,
      Set<String> requestedScope,
      String state,
      String codeChallenge,
      CodeChallengeMethod codeChallengeMethod,
      String nonce,
      UUID userId,
      Instant authenticatedAt,
      Instant createdAt,
      Instant expiresAt,
      String browserBindingHash) {
    this(
        id,
        clientId,
        redirectUri,
        requestedScope,
        state,
        codeChallenge,
        codeChallengeMethod,
        nonce,
        userId,
        authenticatedAt,
        createdAt,
        expiresAt,
        browserBindingHash,
        false);
  }

  public AuthorizationSession(
      String id,
      String clientId,
      String redirectUri,
      Set<String> requestedScope,
      String state,
      String codeChallenge,
      CodeChallengeMethod codeChallengeMethod,
      String nonce,
      UUID userId,
      Instant authenticatedAt,
      Instant createdAt,
      Instant expiresAt) {
    this(
        id,
        clientId,
        redirectUri,
        requestedScope,
        state,
        codeChallenge,
        codeChallengeMethod,
        nonce,
        userId,
        authenticatedAt,
        createdAt,
        expiresAt,
        null);
  }

  public AuthorizationSession {
    requestedScope = Set.copyOf(requestedScope);
  }

  public boolean isAuthenticated() {
    return userId != null;
  }

  public AuthorizationSession withAuthenticatedUser(
      UUID authenticatedUserId, Instant authenticatedAt) {
    return new AuthorizationSession(
        id,
        clientId,
        redirectUri,
        requestedScope,
        state,
        codeChallenge,
        codeChallengeMethod,
        nonce,
        authenticatedUserId,
        authenticatedAt,
        createdAt,
        expiresAt,
        browserBindingHash,
        forceConsent);
  }

  public AuthorizationSession withId(String newId) {
    return new AuthorizationSession(
        newId,
        clientId,
        redirectUri,
        requestedScope,
        state,
        codeChallenge,
        codeChallengeMethod,
        nonce,
        userId,
        authenticatedAt,
        createdAt,
        expiresAt,
        browserBindingHash,
        forceConsent);
  }
}
