package com.oauthserver.persistence;

import org.springframework.boot.autoconfigure.SpringBootApplication;

/** Fixture wyłącznie do testów integracyjnych tego modułu — auth-persistence samo w sobie
 *  nie jest uruchamialną aplikacją (tym jest auth-app), ale @SpringBootTest potrzebuje
 *  jakiejś klasy konfiguracyjnej do component-scanu i autokonfiguracji. */
@SpringBootApplication
class TestApplication {
}
