package com.oauthserver.core.port;

/** Podstawowa ochrona przed brute-force na /login (plan.md §6.8): 5 nieudanych prób / 15 min. */
public interface LoginAttemptStore {
    void recordFailure(String username);

    boolean isLocked(String username);

    void reset(String username);
}
