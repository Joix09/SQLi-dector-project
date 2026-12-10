# --- build stage: compiles the jar and runs the unit tests ---
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B package

# --- runtime stage ---
FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 app && mkdir /logs && chown app /logs
WORKDIR /app
COPY --from=build /build/target/shop-app.jar /app/shop-app.jar
USER app
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/shop-app.jar"]
