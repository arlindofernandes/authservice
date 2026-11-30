package com.auth.authservice;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.ActiveProfiles;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

import com.auth.authservice.support.TestSecurityProperties;

/** Exercises Tomcat's RemoteIpValve through an actual HTTP connector. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.forward-headers-strategy=native",
        "server.tomcat.remoteip.internal-proxies=^127[.]0[.]0[.]1$",
        "server.tomcat.remoteip.trusted-proxies=^198[.]51[.]100[.]10$" })
@ActiveProfiles("test")
@Testcontainers
class RemoteIpValveIntegrationTest {
    @SuppressWarnings("resource")
    @Container static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("authservice-remoteip").withUsername("auth").withPassword("auth");
    @SuppressWarnings("resource")
    @Container static final GenericContainer<?> REDIS = new GenericContainer<>(DockerImageName.parse("redis:7-alpine"))
            .withExposedPorts(6379);

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        TestSecurityProperties.register(registry);
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }
    @LocalServerPort
    private int port;
    @Autowired private StringRedisTemplate redisTemplate;

    private final HttpClient client = HttpClient.newHttpClient();

    @Test
    void trustedLoopbackPeerUsesForwardedClientAndRejectsHeaderManipulationAfterLimit() throws Exception {
        for (int request = 0; request < 5; request++) {
            assertThat(login("203.0.113.20", null).statusCode()).isNotEqualTo(429);
        }
        assertThat(login("203.0.113.20", null).statusCode()).isEqualTo(429);
        assertThat(login("203.0.113.21", null).statusCode()).isNotEqualTo(429);
    }

    @Test
    void ignoresForwardedAndRealIpAndStopsAtUntrustedProxyInChain() throws Exception {
        for (int request = 0; request < 5; request++) {
            assertThat(login("203.0.113.30, 198.51.100.10, 192.0.2.44", "for=198.51.100.99").statusCode())
                    .isNotEqualTo(429);
        }
        assertThat(login("203.0.113.30, 198.51.100.10, 192.0.2.44", "for=198.51.100.99").statusCode())
                .isEqualTo(429);
    }

    @Test
    void acceptsIpv6ClientAndMalformedOrEmptyForwardedValuesDoNotBypassTheLimit() throws Exception {
        for (int request = 0; request < 5; request++) {
            assertThat(login("2001:db8::20", null).statusCode()).isNotEqualTo(429);
        }
        assertThat(login("2001:db8::20", null).statusCode()).isEqualTo(429);
    }

    @Test
    void absentEmptyMalformedAndRepeatedForwardedHeadersAreHandledByTomcat() throws Exception {
        assertThat(login(null, null).statusCode()).isNotEqualTo(429);
        assertThat(login("", null).statusCode()).isNotEqualTo(429);
        assertThat(login("arbitrary-value", null).statusCode()).isNotEqualTo(429);
        assertThat(login("203.0.113.60, 203.0.113.61", null).statusCode()).isNotEqualTo(429);
        assertThat(redisTemplate.keys("rate-limit:login:*")).allMatch(key -> !key.contains("arbitrary-value"));
    }

    @Test
    void multipleForwardedForHeaderOccurrencesAreProcessedByTomcat() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-For", "203.0.113.80")
                .header("X-Forwarded-For", "203.0.113.81")
                .POST(HttpRequest.BodyPublishers.ofString("{}")).build();
        assertThat(client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode()).isNotEqualTo(429);
    }

    @Test
    void equivalentIpv6TextualFormsShareTheForwardedClientIdentity() throws Exception {
        for (int request = 0; request < 5; request++) {
            assertThat(login("2001:db8:0:0:0:0:0:70", null).statusCode()).isNotEqualTo(429);
        }
        assertThat(login("2001:db8::70", null).statusCode()).isEqualTo(429);
    }


    private HttpResponse<String> login(String forwardedFor, String forwarded) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Real-IP", "198.51.100.250")
                .POST(HttpRequest.BodyPublishers.ofString("{}"));
        if (forwardedFor != null) request.header("X-Forwarded-For", forwardedFor);
        if (forwarded != null) request.header("Forwarded", forwarded);
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
