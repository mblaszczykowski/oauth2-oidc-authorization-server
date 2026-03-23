package com.oauthserver.flows.authorize;

import com.oauthserver.core.model.AuthorizationSession;

public sealed interface LoginOutcome {

  record Success(AuthorizationSession session) implements LoginOutcome {}

  record InvalidCredentials() implements LoginOutcome {}

  record LockedOut() implements LoginOutcome {}
}
