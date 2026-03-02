# Multi-stage: warstwa zależności jest cache'owana osobno od źródeł, więc zmiana kodu
# nie powoduje ponownego pobierania całego drzewa Mavena.
FROM eclipse-temurin:21-jdk AS build
WORKDIR /build

COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
COPY backend/auth-core/pom.xml backend/auth-core/
COPY backend/auth-jwt/pom.xml backend/auth-jwt/
COPY backend/auth-pipeline/pom.xml backend/auth-pipeline/
COPY backend/auth-flows/pom.xml backend/auth-flows/
COPY backend/auth-oidc/pom.xml backend/auth-oidc/
COPY backend/auth-persistence/pom.xml backend/auth-persistence/
COPY backend/auth-web/pom.xml backend/auth-web/
COPY backend/auth-admin-api/pom.xml backend/auth-admin-api/
COPY backend/auth-app/pom.xml backend/auth-app/
RUN ./mvnw -B -q dependency:go-offline

COPY backend/ backend/
RUN ./mvnw -B -q -DskipTests package

FROM eclipse-temurin:21-jre AS runtime
WORKDIR /app

# Nie-root: kontener nie potrzebuje uprawnień, których nie używa.
RUN useradd --system --uid 10001 --create-home authserver
USER authserver

COPY --from=build --chown=authserver:authserver /build/backend/auth-app/target/auth-server.jar app.jar

EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=40s --retries=5 \
    CMD ["sh", "-c", "wget -qO- http://localhost:8080/actuator/health | grep -q '\"status\":\"UP\"'"]

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "app.jar"]
