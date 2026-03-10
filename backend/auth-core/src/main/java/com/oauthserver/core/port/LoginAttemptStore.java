package com.oauthserver.core.port;

/** Basic brute-force protection on /login: 5 failed attempts / 15 min. */
public interface LoginAttemptStore {
    void recordFailure(String username);

    boolean isLocked(String username);

    void reset(String username);
}
