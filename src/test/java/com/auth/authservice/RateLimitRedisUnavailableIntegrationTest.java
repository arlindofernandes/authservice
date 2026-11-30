package com.auth.authservice;

import static org.assertj.core.api.Assertions.assertThat;
import java.net.URI; import java.net.http.*;
import org.junit.jupiter.api.Test; import org.springframework.boot.test.context.SpringBootTest; import org.springframework.boot.test.web.server.LocalServerPort; import org.springframework.test.context.*; import org.testcontainers.containers.GenericContainer; import org.testcontainers.containers.PostgreSQLContainer; import org.testcontainers.junit.jupiter.Container; import org.testcontainers.junit.jupiter.Testcontainers; import org.testcontainers.utility.DockerImageName;
import com.auth.authservice.support.TestSecurityProperties;
@Testcontainers @ActiveProfiles("test") @SpringBootTest(webEnvironment=SpringBootTest.WebEnvironment.RANDOM_PORT)
class RateLimitRedisUnavailableIntegrationTest {
 @SuppressWarnings("resource")
 @Container static final PostgreSQLContainer<?> POSTGRES=new PostgreSQLContainer<>("postgres:16-alpine").withDatabaseName("redis-unavailable").withUsername("auth").withPassword("auth");
 @SuppressWarnings("resource")
 @Container static final GenericContainer<?> REDIS=new GenericContainer<>(DockerImageName.parse("redis:7-alpine")).withExposedPorts(6379); @LocalServerPort int port;
 @DynamicPropertySource static void p(DynamicPropertyRegistry r){TestSecurityProperties.register(r);r.add("spring.datasource.url",POSTGRES::getJdbcUrl);r.add("spring.datasource.username",POSTGRES::getUsername);r.add("spring.datasource.password",POSTGRES::getPassword);r.add("spring.data.redis.host",REDIS::getHost);r.add("spring.data.redis.port",()->REDIS.getMappedPort(6379));}
 @Test void failsClosedWithProblemDetailWhenRedisStops() throws Exception {assertThat(call().statusCode()).isNotEqualTo(503);REDIS.stop();HttpResponse<String> response=call();assertThat(response.statusCode()).isEqualTo(503);assertThat(response.headers().firstValue("Content-Type")).hasValueSatisfying(v->assertThat(v).contains("application/problem+json"));assertThat(response.body()).contains("rate-limit-service-unavailable");}
 HttpResponse<String> call()throws Exception{return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+"/auth/login")).header("Content-Type","application/json").POST(HttpRequest.BodyPublishers.ofString("{}",java.nio.charset.StandardCharsets.UTF_8)).build(),HttpResponse.BodyHandlers.ofString());}
}
