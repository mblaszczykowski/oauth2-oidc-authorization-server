package com.oauthserver.persistence;

import org.springframework.boot.autoconfigure.SpringBootApplication;

/** Fixture solely for this module's integration tests — auth-persistence itself is not a
 *  runnable application (auth-app is), but @SpringBootTest needs some configuration class
 *  for component scanning and auto-configuration. */
@SpringBootApplication
class TestApplication {
}
