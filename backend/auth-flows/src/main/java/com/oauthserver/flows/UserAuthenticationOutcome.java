package com.oauthserver.flows;

import com.oauthserver.core.model.User;
import java.time.Instant;

public sealed interface UserAuthenticationOutcome {

  record Authenticated(User user, Instant at) implements UserAuthenticationOutcome {}

  record InvalidCredentials() implements UserAuthenticationOutcome {}

  record LockedOut() implements UserAuthenticationOutcome {}
}
