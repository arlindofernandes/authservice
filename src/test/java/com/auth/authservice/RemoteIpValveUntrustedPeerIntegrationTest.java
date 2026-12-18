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
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.forward-headers-strategy=native", "server.tomcat.remoteip.internal-proxies=^$",
        "server.tomcat.remoteip.trusted-proxies=^$" })
class RemoteIpValveUntrustedPeerIntegrationTest {
    @SuppressWarnings("resource")
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("remoteip-untrusted").withUsername("auth").withPassword("auth");
    @Container
    static final GenericContainer<?> REDIS = TestRedisContainer.create();
    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry r) {
        TestSecurityProperties.register(r);
        r.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        r.add("spring.datasource.username", POSTGRES::getUsername);
        r.add("spring.datasource.password", POSTGRES::getPassword);
        r.add("spring.data.redis.host", REDIS::getHost);
        r.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @Test
    void untrustedPeerIgnoresSpoofedForwardedAddresses() throws Exception {
        assertThat(call("203.0.113.1").statusCode()).isNotEqualTo(429);
        assertThat(call("203.0.113.2").statusCode()).isNotEqualTo(429);
        for (int i = 0; i < 3; i++)
            call("203.0.113." + (10 + i));
        assertThat(call("198.51.100.1").statusCode()).isEqualTo(429);
    }

    private HttpResponse<String> call(String xff) throws Exception {
        return HttpClient.newHttpClient()
                .send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/auth/login"))
                        .header("Content-Type", "application/json").header("X-Forwarded-For", xff)
                        .POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.ofString());
    }
}
