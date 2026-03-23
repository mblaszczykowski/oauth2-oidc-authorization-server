package com.oauthserver.flows;

import com.oauthserver.core.model.RefreshToken;

record IssuedRefreshToken(String rawValue, RefreshToken stored) {}
