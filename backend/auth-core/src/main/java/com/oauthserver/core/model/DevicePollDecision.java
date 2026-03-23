package com.oauthserver.core.model;

import java.time.Duration;

public record DevicePollDecision(boolean tooSoon, Duration interval) {}
