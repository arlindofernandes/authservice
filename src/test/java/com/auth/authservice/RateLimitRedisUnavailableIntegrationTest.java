package com.auth.authservice;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import com.auth.authservice.support.TestRedisContainer;
import com.auth.authservice.support.TestSecurityProperties;

@Testcontainers
@ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RateLimitRedisUnavailableIntegrationTest {
    @SuppressWarnings("resource")
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("redis-unavailable").withUsername("auth").withPassword("auth");

    @Container
    static final GenericContainer<?> REDIS = TestRedisContainer.create();
    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void p(DynamicPropertyRegistry r) {
        TestSecurityProperties.register(r);
        r.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        r.add("spring.datasource.username", POSTGRES::getUsername);
        r.add("spring.datasource.password", POSTGRES::getPassword);
        r.add("spring.data.redis.host", REDIS::getHost);
        r.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @Test
    void failsClosedWithProblemDetailWhenRedisStops() throws Exception {
        var client = HttpClient.newHttpClient();
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        var registration = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/admin/tenants"))
                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"email\":\"admin@acme.test\",\"password\":\"AdminSecret123\",\"tenantName\":\"Acme\",\"slug\":\"acme\"}"))
                .build(), HttpResponse.BodyHandlers.ofString());
        assertThat(registration.statusCode()).isEqualTo(201);
        String accessToken = mapper.readTree(registration.body()).required("accessToken").asText();
        var available = client
                .send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/jwks.json"))
                        .header("Authorization", "Bearer " + accessToken).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
        assertThat(available.statusCode()).isEqualTo(200);
        var docs = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/v3/api-docs")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        var api = mapper.readTree(docs.body());
        assertThat(api.path("paths").path("/.well-known/jwks.json").path("get").at("/responses/503/$ref").asText())
                .isEqualTo("#/components/responses/ServiceUnavailable");
        assertThat(
                api.at("/components/responses/ServiceUnavailable/content/application~1problem+json/schema/$ref")
                        .asText())
                .isEqualTo("#/components/schemas/ProblemDetail");
        REDIS.stop();
        var publicJwks = client
                .send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/jwks.json"))
                        .GET().build(), HttpResponse.BodyHandlers.ofString());
        assertThat(publicJwks.statusCode()).isEqualTo(200);
        assertThat(mapper.readTree(publicJwks.body()).at("/keys/0/kty").asText()).isEqualTo("RSA");
        HttpResponse<String> response = call();
        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(response.headers().firstValue("Content-Type"))
                .hasValueSatisfying(v -> assertThat(v).contains("application/problem+json"));
        assertThat(mapper.readTree(response.body()).path("code").asText()).isEqualTo("rate-limit-service-unavailable");
        var jwks = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/jwks.json"))
                .header("Authorization", "Bearer " + accessToken).header("X-Request-Id", "jwks-unavailable").GET()
                .build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(jwks.statusCode()).isEqualTo(503);
        assertThat(jwks.headers().firstValue("Content-Type"))
                .hasValueSatisfying(v -> assertThat(v).contains("application/problem+json"));
        assertThat(jwks.headers().firstValue("X-Request-Id")).hasValue("jwks-unavailable");
        var problem = mapper.readTree(jwks.body());
        assertThat(problem.path("type").asText()).isEqualTo("/problems/authentication-service-unavailable");
        assertThat(problem.path("code").asText()).isEqualTo("authentication-service-unavailable");
        assertThat(problem.path("status").asInt()).isEqualTo(503);
        assertThat(problem.path("instance").asText()).isEqualTo("/.well-known/jwks.json");
        assertThat(problem.path("title").isTextual()).isTrue();
        assertThat(problem.path("detail").isTextual()).isTrue();
        assertThat(problem.has("fieldErrors")).isFalse();
        assertThat(jwks.headers().firstValue("WWW-Authenticate")).isEmpty();
        assertThat(jwks.body()).doesNotContain("Redis", accessToken);
        var protectedResponse = client
                .send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/tenants/membership-requests"))
                        .header("Authorization", "Bearer " + accessToken)
                        .header("X-Request-Id", "protected-unavailable")
                        .GET().build(), HttpResponse.BodyHandlers.ofString());
        assertThat(protectedResponse.statusCode()).isEqualTo(503);
        assertThat(protectedResponse.headers().firstValue("Content-Type"))
                .hasValueSatisfying(v -> assertThat(v).contains("application/problem+json"));
        assertThat(protectedResponse.headers().firstValue("X-Request-Id")).hasValue("protected-unavailable");
        assertThat(mapper.readTree(protectedResponse.body()).path("code").asText())
                .isEqualTo("authentication-service-unavailable");
    }

    HttpResponse<String> call() throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth/login"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("{}", java.nio.charset.StandardCharsets.UTF_8))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
