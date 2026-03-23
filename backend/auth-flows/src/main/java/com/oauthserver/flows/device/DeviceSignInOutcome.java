package com.oauthserver.flows.device;

import com.oauthserver.core.model.DeviceAuthorization;

public sealed interface DeviceSignInOutcome {

  record Success(DeviceAuthorization authorization) implements DeviceSignInOutcome {}

  record InvalidCredentials() implements DeviceSignInOutcome {}

  record LockedOut() implements DeviceSignInOutcome {}
}
