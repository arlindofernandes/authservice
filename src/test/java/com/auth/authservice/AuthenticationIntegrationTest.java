package com.auth.authservice;

import static java.util.Objects.requireNonNull;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultMatcher;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import com.auth.authservice.support.TestRedisContainer;
import com.auth.authservice.support.TestSecurityProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@Testcontainers
@SpringBootTest(properties = "management.defaults.metrics.export.enabled=true")
@ActiveProfiles("test")
@AutoConfigureMockMvc
class AuthenticationIntegrationTest {

        @SuppressWarnings("resource")
        @Container
        static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
                        .withDatabaseName("authservice")
                        .withUsername("auth")
                        .withPassword("auth");

        @Container
        static final GenericContainer<?> REDIS = TestRedisContainer.createWithFixedPort(availablePort());

        private static int availablePort() {
                try (var socket = new java.net.ServerSocket(0)) {
                        return socket.getLocalPort();
                } catch (java.io.IOException exception) {
                        throw new IllegalStateException("Unable to reserve an isolated Redis test port", exception);
                }
        }

        @Autowired
        private MockMvc mockMvc;

        @Autowired
        private ObjectMapper objectMapper;

        @Autowired
        private org.springdoc.core.customizers.GlobalOpenApiCustomizer sharedContractCustomizer;

        @Autowired
        private JdbcTemplate jdbcTemplate;

        @Autowired
        private StringRedisTemplate redisTemplate;

        @DynamicPropertySource
        static void configureProperties(DynamicPropertyRegistry registry) {
                TestSecurityProperties.register(registry);
                registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
                registry.add("spring.datasource.username", POSTGRES::getUsername);
                registry.add("spring.datasource.password", POSTGRES::getPassword);
                registry.add("spring.data.redis.host", REDIS::getHost);
                registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
                registry.add("spring.jpa.hibernate.ddl-auto", () -> "validate");
                registry.add("spring.jpa.show-sql", () -> false);
        }

        @BeforeEach
        void cleanDatabase() throws Exception {
                jdbcTemplate.execute(
                                "TRUNCATE TABLE refresh_token, user_roles, users, tenant CASCADE");

                TestRedisContainer.flushDb(REDIS);
        }

        @Test
        void authenticatesRolesRotatesRefreshTokensAndInvalidatesLoggedOutTokens() throws Exception {
                JsonNode admin = register("admin@acme.test", "AdminSecret123", "Acme");

                String adminAccessToken = requireNonNull(admin.required("accessToken").asText());
                String adminRefreshToken = requireNonNull(admin.required("refreshToken").asText());

                mockMvc.perform(get("/api/admin").header("Authorization", "Bearer " + adminAccessToken))
                                .andExpect(status().isOk());
                MvcResult accessDenied = mockMvc.perform(get("/api/user")
                                .header("Authorization", "Bearer " + adminAccessToken))
                                .andExpect(status().isForbidden())
                                .andReturn();
                assertProblemCode(accessDenied, "access-denied");

                JsonNode rotated = refresh(adminRefreshToken, status().isOk());
                assertThat(rotated.required("refreshToken").asText()).isNotEqualTo(adminRefreshToken);

                Integer rawTokenRows = jdbcTemplate.queryForObject(
                                "select count(*) from refresh_token where token_hash = ?", Integer.class,
                                adminRefreshToken);
                Integer hashedTokenRows = jdbcTemplate.queryForObject(
                                "select count(*) from refresh_token where length(token_hash) = 64", Integer.class);
                assertThat(rawTokenRows).isZero();
                assertThat(hashedTokenRows).isGreaterThanOrEqualTo(2);

                String rotatedRefreshToken = rotated.required("refreshToken").asText();
                String rotatedAccessToken = rotated.required("accessToken").asText();

                mockMvc.perform(post("/auth/logout")
                                .header("Authorization", "Bearer " + rotatedAccessToken)
                                .contentType("application/json")
                                .content(requireNonNull(objectMapper.writeValueAsString(
                                                Map.of("refreshToken", rotatedRefreshToken)))))
                                .andExpect(status().isNoContent());

                // Um token já rotacionado não pode ser reutilizado.
                refresh(adminRefreshToken, status().isUnauthorized());

                // O refresh token revogado não pode ser reutilizado.
                refresh(requireNonNull(rotatedRefreshToken), status().isUnauthorized());

                // O access token também não pode mais ser utilizado.
                MvcResult revokedAccessToken = mockMvc.perform(get("/api/admin")
                                .header("Authorization", "Bearer " + rotatedAccessToken))
                                .andExpect(status().isUnauthorized())
                                .andReturn();
                assertProblemCode(revokedAccessToken, "invalid-token");
        }

        @Test
        void retriesLogoutAfterRedisBlacklistWriteFailureWithoutRevokingRefreshToken() throws Exception {
                JsonNode tokens = register("admin@logout-failure.test", "Password123", "Logout failure",
                                "logout-failure");
                String access = tokens.required("accessToken").asText();
                String refresh = tokens.required("refreshToken").asText();
                String refreshHash = java.util.HexFormat.of()
                                .formatHex(java.security.MessageDigest.getInstance("SHA-256")
                                                .digest(refresh.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                String accessHash = java.util.HexFormat.of()
                                .formatHex(java.security.MessageDigest.getInstance("SHA-256")
                                                .digest(access.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                TestRedisContainer.denyBlacklistSet(REDIS);
                try {
                        MvcResult failed = mockMvc.perform(post("/auth/logout")
                                        .header("Authorization", "Bearer " + access)
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refresh))))
                                        .andExpect(status().isServiceUnavailable()).andReturn();
                        assertProblemCode(failed, "authentication-service-unavailable");
                        assertThat(jdbcTemplate.queryForObject("SELECT revoked FROM refresh_token WHERE token_hash = ?",
                                        Boolean.class, refreshHash)).isFalse();
                        assertThat(redisTemplate.hasKey("token-blacklist:" + accessHash)).isFalse();
                } finally {
                        TestRedisContainer.restoreAcl(REDIS);
                }
                mockMvc.perform(get("/api/admin").header("Authorization", "Bearer " + access))
                                .andExpect(status().isOk());
                mockMvc.perform(post("/auth/logout").header("Authorization", "Bearer " + access)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of("refreshToken", refresh))))
                                .andExpect(status().isNoContent());
                assertThat(jdbcTemplate.queryForObject("SELECT revoked FROM refresh_token WHERE token_hash = ?",
                                Boolean.class, refreshHash)).isTrue();
                assertThat(redisTemplate.hasKey("token-blacklist:" + accessHash)).isTrue();
                mockMvc.perform(get("/api/admin").header("Authorization", "Bearer " + access))
                                .andExpect(status().isUnauthorized());
        }

        @Test
        void deniesAuthenticationWhenBlacklistReadPermissionIsMissing() throws Exception {
                JsonNode tokens = register("admin@exists-failure.test", "Password123", "Exists failure",
                                "exists-failure");
                TestRedisContainer.denyRuntimePermission(REDIS, "exists");
                try {
                        MvcResult result = mockMvc.perform(get("/api/admin")
                                        .header("Authorization", "Bearer " + tokens.required("accessToken").asText()))
                                        .andExpect(status().isServiceUnavailable()).andReturn();
                        assertProblemCode(result, "authentication-service-unavailable");
                } finally {
                        TestRedisContainer.restoreAcl(REDIS);
                }
                mockMvc.perform(get("/api/admin")
                                .header("Authorization", "Bearer " + tokens.required("accessToken").asText()))
                                .andExpect(status().isOk());
        }

        @Test
        void deniesAuthenticationWhenRuntimeRedisCredentialsAreInvalid() throws Exception {
                JsonNode tokens = register("admin@redis-credentials.test", "Password123", "Redis credentials",
                                "redis-credentials");
                String access = tokens.required("accessToken").asText();
                TestRedisContainer.invalidateRuntimeCredentials(REDIS);
                try {
                        MvcResult result = mockMvc.perform(get("/api/admin")
                                        .header("Authorization", "Bearer " + access))
                                        .andExpect(status().isServiceUnavailable()).andReturn();
                        assertProblemCode(result, "authentication-service-unavailable");
                } finally {
                        TestRedisContainer.restoreAcl(REDIS);
                }
                mockMvc.perform(get("/api/admin").header("Authorization", "Bearer " + access))
                                .andExpect(status().isOk());
        }

        @Test
        void deniesAuthenticationWhileRedisIsStoppedAndRecoversAfterRestart() throws Exception {
                JsonNode tokens = register("admin@redis-stopped.test", "Password123", "Redis stopped",
                                "redis-stopped");
                String access = tokens.required("accessToken").asText();
                org.testcontainers.DockerClientFactory.instance().client()
                                .stopContainerCmd(REDIS.getContainerId()).exec();
                try {
                        MvcResult result = mockMvc.perform(get("/api/admin")
                                        .header("Authorization", "Bearer " + access))
                                        .andExpect(status().isServiceUnavailable()).andReturn();
                        assertProblemCode(result, "authentication-service-unavailable");
                } finally {
                        org.testcontainers.DockerClientFactory.instance().client()
                                        .startContainerCmd(REDIS.getContainerId()).exec();
                }
                boolean recovered = false;
                for (int attempt = 0; attempt < 30; attempt++) {
                        try {
                                recovered = mockMvc.perform(get("/api/admin")
                                                .header("Authorization", "Bearer " + access))
                                                .andReturn().getResponse().getStatus() == 200;
                                if (recovered)
                                        break;
                        } catch (org.springframework.dao.DataAccessException exception) {
                                // The Redis connection may still be recovering after restart.
                        }
                        Thread.sleep(100);
                }
                assertThat(recovered).isTrue();
        }

        @Test
        void deniesAuthenticationWhenRedisCommandTimesOut() throws Exception {
                JsonNode tokens = register("admin@redis-timeout.test", "Password123", "Redis timeout",
                                "redis-timeout");
                String access = tokens.required("accessToken").asText();
                var paused = REDIS.execInContainer("sh", "-c",
                                "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin CLIENT PAUSE 6000 ALL");
                assertThat(paused.getStdout().trim()).isEqualTo("OK");
                MvcResult result = mockMvc.perform(get("/api/admin")
                                .header("Authorization", "Bearer " + access))
                                .andExpect(status().isServiceUnavailable()).andReturn();
                assertProblemCode(result, "authentication-service-unavailable");
                var resumed = REDIS.execInContainer("sh", "-c",
                                "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin PING");
                assertThat(resumed.getStdout().trim()).isEqualTo("PONG");
                mockMvc.perform(get("/api/admin").header("Authorization", "Bearer " + access))
                                .andExpect(status().isOk());
        }

        @Test
        void deniesAuthenticationWhenBlacklistNamespaceIsNotAuthorized() throws Exception {
                JsonNode tokens = register("admin@blacklist-namespace.test", "Password123", "Blacklist namespace",
                                "blacklist-namespace");
                String access = tokens.required("accessToken").asText();
                TestRedisContainer.denyRuntimeNamespace(REDIS, "blacklist");
                try {
                        MvcResult result = mockMvc.perform(get("/api/admin")
                                        .header("Authorization", "Bearer " + access))
                                        .andExpect(status().isServiceUnavailable()).andReturn();
                        assertProblemCode(result, "authentication-service-unavailable");
                } finally {
                        TestRedisContainer.restoreAcl(REDIS);
                }
                mockMvc.perform(get("/api/admin").header("Authorization", "Bearer " + access))
                                .andExpect(status().isOk());
        }

        @Test
        void deniesLoginWhenRateLimitNamespaceIsNotAuthorized() throws Exception {
                TestRedisContainer.denyRuntimeNamespace(REDIS, "rate-limit");
                try {
                        MvcResult result = mockMvc.perform(post("/auth/login")
                                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                                        .andExpect(status().isServiceUnavailable()).andReturn();
                        assertProblemCode(result, "rate-limit-service-unavailable");
                } finally {
                        TestRedisContainer.restoreAcl(REDIS);
                }
                mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content("{}"))
                                .andExpect(status().isBadRequest());
        }

        @org.junit.jupiter.params.ParameterizedTest
        @org.junit.jupiter.params.provider.ValueSource(strings = { "eval", "evalsha", "incr", "expire" })
        void deniesLoginWhenRateLimitScriptCannotRun(String permission) throws Exception {
                if (permission.equals("eval")) {
                        var flushed = REDIS.execInContainer("sh", "-c",
                                        "REDISCLI_AUTH=\"$REDIS_ADMIN_PASSWORD\" redis-cli --user redis_admin SCRIPT FLUSH");
                        assertThat(flushed.getStdout().trim()).isEqualTo("OK");
                }
                TestRedisContainer.denyRuntimePermission(REDIS, permission);
                try {
                        MvcResult result = mockMvc.perform(post("/auth/login")
                                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                                        .andExpect(status().isServiceUnavailable()).andReturn();
                        assertProblemCode(result, "rate-limit-service-unavailable");
                } finally {
                        TestRedisContainer.restoreAcl(REDIS);
                }
        }

        @Test
        void readinessFailsWhenRedisInfoPermissionIsMissingButLivenessRemainsUp() throws Exception {
                TestRedisContainer.denyRuntimePermission(REDIS, "info");
                try {
                        mockMvc.perform(get("/actuator/health/readiness")).andExpect(status().isServiceUnavailable());
                        mockMvc.perform(get("/actuator/health/liveness")).andExpect(status().isOk());
                } finally {
                        TestRedisContainer.restoreAcl(REDIS);
                }
                mockMvc.perform(get("/actuator/health/readiness")).andExpect(status().isOk());
        }

        private JsonNode register(@NonNull String email, @NonNull String password, @NonNull String tenantName)
                        throws Exception {
                return register(email, password, tenantName, tenantName.toLowerCase(java.util.Locale.ROOT));
        }

        private JsonNode register(@NonNull String email, @NonNull String password, @NonNull String tenantName,
                        @NonNull String slug) throws Exception {
                MvcResult result = mockMvc.perform(post("/admin/tenants")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                .contentType("application/json")
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "email", email,
                                                "password", password,
                                                "tenantName", tenantName,
                                                "slug", slug)))))
                                .andExpect(status().isCreated())
                                .andReturn();
                return objectMapper.readTree(result.getResponse().getContentAsString());
        }

        private JsonNode refresh(@NonNull String token, @NonNull ResultMatcher expectedStatus)
                        throws Exception {
                MvcResult result = mockMvc.perform(post("/auth/refresh")
                                .contentType("application/json")
                                .content(requireNonNull(
                                                objectMapper.writeValueAsString(Map.of("refreshToken", token)))))
                                .andExpect(expectedStatus)
                                .andReturn();
                return objectMapper.readTree(result.getResponse().getContentAsString());
        }

        @Test
        void isolatesAuthenticationBetweenTenants() throws Exception {
                JsonNode acmeAdmin = register(
                                "admin@acme.test",
                                "AdminSecret123",
                                "Acme");

                JsonNode betaAdmin = register(
                                "admin@beta.test",
                                "BetaSecret123",
                                "Beta");

                String acmeAccessToken = acmeAdmin.required("accessToken").asText();
                String betaAccessToken = betaAdmin.required("accessToken").asText();

                // O administrador do tenant Acme acessa sua própria área.
                mockMvc.perform(get("/api/admin")
                                .header("Authorization", "Bearer " + acmeAccessToken))
                                .andExpect(status().isOk());

                // O administrador do tenant Beta acessa sua própria área.
                mockMvc.perform(get("/api/admin")
                                .header("Authorization", "Bearer " + betaAccessToken))
                                .andExpect(status().isOk());
        }

        @Test
        void allowsSameEmailInDifferentTenants() throws Exception {
                JsonNode acmeUser = register(
                                "admin@company.test",
                                "Password123",
                                "Acme");

                JsonNode betaUser = register(
                                "admin@company.test",
                                "Password123",
                                "Beta");

                assertThat(acmeUser.hasNonNull("accessToken")).isTrue();
                assertThat(betaUser.hasNonNull("accessToken")).isTrue();

                Integer tenantCount = jdbcTemplate.queryForObject(
                                "SELECT COUNT(DISTINCT tenant_id) FROM users WHERE email = ?",
                                Integer.class,
                                "admin@company.test");

                assertThat(tenantCount).isEqualTo(2);
        }

        @Test
        void createsSeparateTenantsWithTheSameNameAndIsolatesAuthentication() throws Exception {
                JsonNode first = register("admin@company.test", "Password123", "Acme", "acme");
                JsonNode second = register("admin@company.test", "OtherPassword123", "Acme", "acme-2");
                assertThat(first.required("tenantSlug").asText()).isEqualTo("acme");
                assertThat(second.required("tenantSlug").asText()).isEqualTo("acme-2");

                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant WHERE name = ?", Integer.class,
                                "Acme"))
                                .isEqualTo(2);
                assertThat(jdbcTemplate.queryForList("SELECT slug FROM tenant WHERE name = ? ORDER BY slug",
                                String.class, "Acme"))
                                .containsExactly("acme", "acme-2");
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(DISTINCT tenant_id) FROM users WHERE email = ?",
                                Integer.class, "admin@company.test")).isEqualTo(2);
                login("acme", "admin@company.test", "Password123", status().isOk());
                login("acme-2", "admin@company.test", "OtherPassword123", status().isOk());
                login("acme", "admin@company.test", "OtherPassword123", status().isUnauthorized());
        }

        @Test
        void rejectsBlankTenantNameAndSlug() throws Exception {
                MvcResult name = mockMvc.perform(post("/admin/tenants")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of("tenantName", " ",
                                                "email", "admin@blank.test", "password", "Password123", "slug",
                                                "blank"))))
                                .andExpect(status().isBadRequest()).andReturn();
                assertProblemCode(name, "validation-error");
                MvcResult slug = mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of("tenantSlug", " ",
                                                "email", "admin@blank.test", "password", "Password123"))))
                                .andExpect(status().isBadRequest()).andReturn();
                assertProblemCode(slug, "validation-error");
        }

        @Test
        void rejectsMissingEmptyAndOverlongTenantNamesBeforePersistence() throws Exception {
                for (Map<String, String> body : java.util.List.of(
                                Map.of("email", "admin@validation.test", "password", "Password123", "slug", "valid"),
                                Map.of("email", "admin@validation.test", "password", "Password123", "tenantName", "",
                                                "slug", "valid"),
                                Map.of("email", "admin@validation.test", "password", "Password123", "tenantName",
                                                "x".repeat(256), "slug", "valid"))) {
                        MvcResult result = mockMvc.perform(post("/admin/tenants")
                                        .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .content(objectMapper.writeValueAsString(body)))
                                        .andExpect(status().isBadRequest()).andReturn();
                        assertProblemCode(result, "validation-error");
                        assertThat(objectMapper.readTree(result.getResponse().getContentAsString())
                                        .path("fieldErrors").hasNonNull("tenantName")).isTrue();
                }
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant", Integer.class)).isZero();
        }

        @Test
        void provisionsExplicitSlugAndNameAtTheLengthLimit() throws Exception {
                String name = "n".repeat(255);
                String slug = "s".repeat(255);
                JsonNode response = register("admin@long-name.test", "Password123", name, slug);
                assertThat(response.required("tenantSlug").asText()).isEqualTo(slug);
                assertThat(jdbcTemplate.queryForObject("SELECT slug FROM tenant WHERE name = ?", String.class, name))
                                .isEqualTo(slug);
        }

        @org.junit.jupiter.params.ParameterizedTest
        @org.junit.jupiter.params.provider.NullAndEmptySource
        @org.junit.jupiter.params.provider.ValueSource(strings = { " ", "Upper", "a_b", "a--b", "-start", "end-", "a.b",
                        "café", "a b" })
        void rejectsInvalidProvisioningSlugs(String slug) throws Exception {
                var body = new java.util.HashMap<String, Object>();
                body.put("tenantName", "Valid name");
                body.put("email", "admin@invalid-slug.test");
                body.put("password", "Password123");
                body.put("slug", slug);
                MvcResult result = mockMvc.perform(post("/admin/tenants")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                .contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(body)))
                                .andExpect(status().isBadRequest()).andReturn();
                assertProblemCode(result, "validation-error");
                assertThat(objectMapper.readTree(result.getResponse().getContentAsString()).path("fieldErrors")
                                .hasNonNull("slug"))
                                .isTrue();
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant", Integer.class)).isZero();
        }

        @Test
        void rejectsMissingAndOverlongProvisioningSlugs() throws Exception {
                for (Map<String, String> body : java.util.List.of(
                                Map.of("tenantName", "Valid", "email", "admin@missing.test", "password", "Password123"),
                                Map.of("tenantName", "Valid", "email", "admin@missing.test", "password", "Password123",
                                                "slug", "s".repeat(256)))) {
                        MvcResult result = mockMvc.perform(post("/admin/tenants")
                                        .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .content(objectMapper.writeValueAsString(body)))
                                        .andExpect(status().isBadRequest()).andReturn();
                        assertProblemCode(result, "validation-error");
                        assertThat(objectMapper.readTree(result.getResponse().getContentAsString()).path("fieldErrors")
                                        .hasNonNull("slug"))
                                        .isTrue();
                }
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant", Integer.class)).isZero();
        }

        @Test
        void rejectsDuplicateSlugForDifferentAndMatchingNames() throws Exception {
                register("first@conflict.test", "Password123", "First", "shared");
                for (String name : java.util.List.of("First", "Different")) {
                        MvcResult result = mockMvc.perform(post("/admin/tenants")
                                        .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .content(objectMapper.writeValueAsString(Map.of(
                                                        "tenantName", name, "slug", "shared", "email",
                                                        "other@conflict.test", "password", "Password123"))))
                                        .andExpect(status().isConflict()).andReturn();
                        assertProblemCode(result, "resource-conflict");
                }
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant WHERE slug='shared'",
                                Integer.class)).isEqualTo(1);
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM users WHERE email='other@conflict.test'",
                                Integer.class)).isZero();
        }

        @Test
        void preservesLoginAndMembershipForLegacySlugOutsideNewPattern() throws Exception {
                register("admin@legacy.test", "Password123", "Legacy", "legacy-seed");
                assertThat(jdbcTemplate.update("UPDATE tenant SET slug = ? WHERE slug = ?", "legacy_slug",
                                "legacy-seed"))
                                .isEqualTo(1);
                login("legacy_slug", "admin@legacy.test", "Password123", status().isOk());
                mockMvc.perform(post("/auth/membership-requests").contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of("tenantSlug", "legacy_slug",
                                                "email", "member@legacy.test", "password", "Password123"))))
                                .andExpect(status().isAccepted());
        }

        @Test
        void removesLegacyTenantRegistrationRouteWithoutPersistingData() throws Exception {
                JsonNode tenantAdmin = register("admin@acme.test", "AdminSecret123", "Acme");
                Integer tenantsBefore = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant", Integer.class);
                Integer usersBefore = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM users", Integer.class);

                mockMvc.perform(post("/auth/register")
                                .header("Authorization", "Bearer " + tenantAdmin.required("accessToken").asText())
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "email", "admin@beta.test",
                                                "password", "AdminSecret123",
                                                "tenantName", "Beta")))))
                                .andExpect(status().isNotFound());

                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant", Integer.class))
                                .isEqualTo(tenantsBefore);
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM users", Integer.class))
                                .isEqualTo(usersBefore);

                mockMvc.perform(post("/admin/tenants")
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content("{}"))
                                .andExpect(status().isUnauthorized());
        }

        @Test
        void doesNotCreateHttpSession() throws Exception {
                MvcResult result = mockMvc.perform(get("/api/admin"))
                                .andExpect(status().isUnauthorized())
                                .andReturn();

                assertThat(result.getRequest().getSession(false)).isNull();
                assertThat(result.getResponse().getHeader("WWW-Authenticate")).isEqualTo("Bearer");
                assertProblemCode(result, "unauthorized");
        }

        @Test
        void exposesOpenApiDocumentationWithoutAuthentication() throws Exception {
                mockMvc.perform(get("/v3/api-docs"))
                                .andExpect(status().isOk());
        }

        @Test
        void matchesDocumentedSuccessContractsAcrossProductionEndpoints() throws Exception {
                JsonNode api = openApi();
                MvcResult created = mockMvc.perform(post("/admin/tenants")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"email\":\"admin@acme.test\",\"password\":\"AdminSecret123\",\"tenantName\":\"Acme\",\"slug\":\"acme\"}"))
                                .andReturn();
                JsonNode registration = assertDocumentedJson(api, "/admin/tenants", "post", created, 201,
                                "TenantProvisioningResponse");
                assertThat(registration.path("tenantSlug").asText()).isEqualTo("acme");
                MvcResult login = mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                                .content("{\"tenantSlug\":\"acme\",\"email\":\"admin@acme.test\",\"password\":\"AdminSecret123\"}"))
                                .andReturn();
                JsonNode tokens = assertDocumentedJson(api, "/auth/login", "post", login, 200, "AuthResponse");
                MvcResult refreshed = mockMvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(
                                                Map.of("refreshToken", tokens.path("refreshToken").asText()))))
                                .andReturn();
                JsonNode rotated = assertDocumentedJson(api, "/auth/refresh", "post", refreshed, 200, "AuthResponse");
                String authorization = "Bearer " + registration.path("accessToken").asText();
                MvcResult submitted = mockMvc.perform(post("/auth/membership-requests")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"tenantSlug\":\"acme\",\"email\":\"member@acme.test\",\"password\":\"MemberSecret123\"}"))
                                .andReturn();
                JsonNode member = assertDocumentedJson(api, "/auth/membership-requests", "post", submitted, 202,
                                "MembershipRequestResponse");
                assertThat(member.path("id").isTextual()).isTrue();
                assertThat(member.path("email").isTextual()).isTrue();
                assertThat(member.path("requestedAt").isTextual()).isTrue();
                MvcResult list = mockMvc
                                .perform(get("/tenants/membership-requests").header("Authorization", authorization))
                                .andReturn();
                assertThat(list.getResponse().getStatus()).isEqualTo(200);
                assertThat(MediaType.APPLICATION_JSON.isCompatibleWith(
                                MediaType.parseMediaType(requireNonNull(list.getResponse().getContentType()))))
                                .isTrue();
                assertThat(api.path("paths").path("/tenants/membership-requests").path("get")
                                .at("/responses/200/content/application~1json/schema/items/$ref").asText())
                                .isEqualTo("#/components/schemas/MembershipRequestResponse");
                assertThat(objectMapper.readTree(list.getResponse().getContentAsString()).get(0).path("id"))
                                .isEqualTo(member.path("id"));
                MvcResult approved = mockMvc
                                .perform(post("/tenants/membership-requests/{requestId}/approve",
                                                member.path("id").asText()).header("Authorization", authorization))
                                .andReturn();
                assertDocumentedEmpty(api, "/tenants/membership-requests/{requestId}/approve", approved);
                MvcResult logout = mockMvc.perform(post("/auth/logout")
                                .header("Authorization", "Bearer " + rotated.path("accessToken").asText())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(
                                                Map.of("refreshToken", rotated.path("refreshToken").asText()))))
                                .andReturn();
                assertDocumentedEmpty(api, "/auth/logout", logout);
                MvcResult jwks = mockMvc.perform(get("/.well-known/jwks.json").header("X-Request-Id", "contract-test"))
                                .andReturn();
                assertThat(jwks.getResponse().getStatus()).isEqualTo(200);
                assertThat(jwks.getResponse().getHeader("X-Request-Id")).isEqualTo("contract-test");
                assertThat(MediaType.APPLICATION_JSON.isCompatibleWith(
                                MediaType.parseMediaType(requireNonNull(jwks.getResponse().getContentType()))))
                                .isTrue();
                assertThat(api.path("paths").path("/.well-known/jwks.json").path("get")
                                .at("/responses/200/content/application~1json/schema/type").asText())
                                .isEqualTo("object");
                assertThat(objectMapper.readTree(jwks.getResponse().getContentAsString()).at("/keys/0/kty").asText())
                                .isEqualTo("RSA");
        }

        @Test
        void matchesDocumentedProblemsFromMvcAndSecurity() throws Exception {
                JsonNode api = openApi();
                MvcResult validation = mockMvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                                .content("{}").header("X-Request-Id", "problem-test")).andReturn();
                assertDocumentedProblem(api, "/auth/login", "post", validation, 400, "validation-error", true);
                assertThat(validation.getResponse().getHeader("X-Request-Id")).isEqualTo("problem-test");
                MvcResult invalidJwt = mockMvc
                                .perform(get("/.well-known/jwks.json").header("Authorization", "Bearer malformed"))
                                .andReturn();
                assertDocumentedProblem(api, "/.well-known/jwks.json", "get", invalidJwt, 401, "invalid-token", false);
                assertThat(invalidJwt.getResponse().getHeader("WWW-Authenticate")).isEqualTo("Bearer");
                assertThat(invalidJwt.getResponse().getHeader("X-Request-Id")).isNotBlank();
                MvcResult platform = mockMvc
                                .perform(post("/admin/tenants").contentType(MediaType.APPLICATION_JSON).content("{}"))
                                .andReturn();
                assertDocumentedProblem(api, "/admin/tenants", "post", platform, 401, "invalid-platform-admin-token",
                                false);
                assertThat(platform.getResponse().getHeader("WWW-Authenticate")).isEqualTo("AdminToken");
                MvcResult invalidRefresh = mockMvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                                .content("{\"refreshToken\":\"invalid\"}")).andReturn();
                assertDocumentedProblem(api, "/auth/refresh", "post", invalidRefresh, 401, "invalid-refresh-token",
                                false);
        }

        @Test
        void rejectsReusedAndExpiredRefreshTokensAndRevokesOtherSessions() throws Exception {
                JsonNode api = openApi();
                JsonNode first = register("admin@acme.test", "AdminSecret123", "Acme");
                JsonNode second = login("acme", "admin@acme.test", "AdminSecret123", status().isOk());
                String oldToken = first.path("refreshToken").asText();
                JsonNode replacement = refresh(oldToken, status().isOk());
                MvcResult reuse = mockMvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of("refreshToken", oldToken))))
                                .andReturn();
                assertDocumentedProblem(api, "/auth/refresh", "post", reuse, 401, "invalid-refresh-token", false);
                refresh(replacement.path("refreshToken").asText(), status().isUnauthorized());
                refresh(second.path("refreshToken").asText(), status().isUnauthorized());
                JsonNode fresh = login("acme", "admin@acme.test", "AdminSecret123", status().isOk());
                String raw = fresh.path("refreshToken").asText();
                String hash = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                                .digest(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                assertThat(jdbcTemplate.update(
                                "UPDATE refresh_token SET expiry_date = CURRENT_TIMESTAMP - INTERVAL '1 day' WHERE token_hash = ?",
                                hash)).isEqualTo(1);
                MvcResult expired = mockMvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of("refreshToken", raw)))).andReturn();
                assertDocumentedProblem(api, "/auth/refresh", "post", expired, 401, "invalid-refresh-token", false);
        }

        @Test
        void rejectsExpiredAccessTokenOnLogout() throws Exception {
                JsonNode api = openApi();
                JsonNode admin = register("admin@acme.test", "AdminSecret123", "Acme");
                var jwtProperties = new com.auth.authservice.config.JwtProperties();
                jwtProperties.setPrivateKey(TestSecurityProperties.privateKey());
                var claims = io.jsonwebtoken.Jwts.parserBuilder().setSigningKey(jwtPublicKey()).build()
                                .parseClaimsJws(admin.path("accessToken").asText()).getBody();
                String expired = io.jsonwebtoken.Jwts.builder().setClaims(claims)
                                .setExpiration(java.util.Date.from(java.time.Instant.now().minusSeconds(120)))
                                .signWith(jwtProperties.getPrivateKey(), io.jsonwebtoken.SignatureAlgorithm.RS256)
                                .compact();
                MvcResult result = mockMvc.perform(post("/auth/logout").header("Authorization", "Bearer " + expired)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(
                                                Map.of("refreshToken", admin.path("refreshToken").asText()))))
                                .andReturn();
                assertDocumentedProblem(api, "/auth/logout", "post", result, 401, "invalid-token", false);
                assertThat(result.getResponse().getHeader("WWW-Authenticate")).isEqualTo("Bearer");
                refresh(admin.path("refreshToken").asText(), status().isOk());
        }

        private java.security.PublicKey jwtPublicKey() throws Exception {
                return java.security.KeyFactory.getInstance("RSA")
                                .generatePublic(new java.security.spec.X509EncodedKeySpec(
                                                java.util.Base64.getDecoder()
                                                                .decode(TestSecurityProperties.publicKey())));
        }

        private JsonNode openApi() throws Exception {
                return objectMapper.readTree(mockMvc.perform(get("/v3/api-docs")).andExpect(status().isOk())
                                .andReturn().getResponse().getContentAsString());
        }

        private JsonNode assertDocumentedJson(JsonNode api, String path, String method, MvcResult result, int status,
                        String schemaName) throws Exception {
                assertThat(result.getResponse().getStatus()).isEqualTo(status);
                assertThat(MediaType.APPLICATION_JSON.isCompatibleWith(
                                MediaType.parseMediaType(requireNonNull(result.getResponse().getContentType()))))
                                .isTrue();
                assertThat(api.path("paths").path(path).path(method).path("responses").path(Integer.toString(status))
                                .at("/content/application~1json/schema/$ref").asText())
                                .isEqualTo("#/components/schemas/" + schemaName);
                JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
                if ("AuthResponse".equals(schemaName) || "TenantProvisioningResponse".equals(schemaName)) {
                        for (String field : java.util.List.of("accessToken", "refreshToken", "tokenType")) {
                                assertThat(body.path(field).isTextual()).isTrue();
                                assertThat(body.path(field).asText()).isNotBlank();
                        }
                        assertThat(body.path("tokenType").asText()).isEqualTo("Bearer");
                        assertThat(body.path("expiresIn").isIntegralNumber()).isTrue();
                        assertThat(body.path("expiresIn").asLong()).isEqualTo(900);
                }
                return body;
        }

        private void assertDocumentedEmpty(JsonNode api, String path, MvcResult result) throws Exception {
                assertThat(result.getResponse().getStatus()).isEqualTo(204);
                assertThat(result.getResponse().getContentAsByteArray()).isEmpty();
                assertThat(api.path("paths").path(path).path("post").path("responses").path("204").has("content"))
                                .isFalse();
        }

        private void assertDocumentedProblem(JsonNode api, String path, String method, MvcResult result, int status,
                        String code, boolean hasFieldErrors) throws Exception {
                assertThat(result.getResponse().getStatus()).isEqualTo(status);
                assertThat(MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(
                                MediaType.parseMediaType(requireNonNull(result.getResponse().getContentType()))))
                                .isTrue();
                String ref = api.path("paths").path(path).path(method).path("responses").path(Integer.toString(status))
                                .path("$ref").asText();
                assertThat(ref).startsWith("#/components/responses/");
                JsonNode response = api.path("components").path("responses")
                                .path(ref.substring(ref.lastIndexOf('/') + 1));
                assertThat(response.at("/content/application~1problem+json/schema/$ref").asText())
                                .isEqualTo("#/components/schemas/ProblemDetail");
                JsonNode problem = objectMapper.readTree(result.getResponse().getContentAsString());
                for (String field : java.util.List.of("type", "title", "detail", "instance", "code")) {
                        assertThat(problem.path(field).isTextual()).as(field).isTrue();
                        assertThat(problem.path(field).asText()).as(field).isNotBlank();
                }
                assertThat(problem.path("type").asText()).isEqualTo("/problems/" + code);
                assertThat(problem.path("code").asText()).isEqualTo(code);
                assertThat(problem.path("status").isIntegralNumber()).isTrue();
                assertThat(problem.path("status").asInt()).isEqualTo(status);
                assertThat(problem.path("instance").asText()).isEqualTo(result.getRequest().getRequestURI());
                assertThat(problem.has("fieldErrors")).isEqualTo(hasFieldErrors);
                if (hasFieldErrors) {
                        assertThat(problem.path("fieldErrors").isObject()).isTrue();
                        problem.path("fieldErrors").elements()
                                        .forEachRemaining(value -> assertThat(value.isTextual()).isTrue());
                }
        }

        @Test
        void documentsProductionOperationsAndTheirResponses() throws Exception {
                JsonNode api = objectMapper.readTree(mockMvc.perform(get("/v3/api-docs"))
                                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
                assertThat(api.at("/info/description").asText()).contains("X-Request-Id", "128", "generated");
                assertOperation(api, "/auth/login", "post", "200", "LoginRequest", "AuthResponse", null,
                                Map.of("400", "BadRequest", "401", "Unauthorized", "429", "TooManyRequests", "500",
                                                "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/auth/refresh", "post", "200", "RefreshRequest", "AuthResponse", null,
                                Map.of("400", "BadRequest", "401", "Unauthorized", "429", "TooManyRequests", "500",
                                                "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/auth/membership-requests", "post", "202", "MembershipRequestCreateRequest",
                                "MembershipRequestResponse", null,
                                Map.of("400", "BadRequest", "401", "Unauthorized", "409", "Conflict", "429",
                                                "TooManyRequests", "500", "InternalServerError", "503",
                                                "ServiceUnavailable"));
                assertOperation(api, "/auth/logout", "post", "204", "RefreshRequest", null, "bearerAuth",
                                Map.of("400", "BadRequest", "401", "Unauthorized", "500", "InternalServerError", "503",
                                                "ServiceUnavailable"));
                assertOperation(api, "/admin/tenants", "post", "201", "RegisterRequest", "TenantProvisioningResponse",
                                "platformAdminToken",
                                Map.of("400", "BadRequest", "401", "Unauthorized", "409", "Conflict", "429",
                                                "TooManyRequests", "500", "InternalServerError", "503",
                                                "ServiceUnavailable"));
                assertOperation(api, "/tenants/membership-requests", "get", "200", null, null, "bearerAuth",
                                Map.of("401", "Unauthorized", "403", "Forbidden", "500", "InternalServerError", "503",
                                                "ServiceUnavailable"));
                assertOperation(api, "/tenants/membership-requests/{requestId}/approve", "post", "204", null, null,
                                "bearerAuth",
                                Map.of("400", "BadRequest", "401", "Unauthorized", "403", "Forbidden", "404",
                                                "NotFound", "409", "Conflict", "500", "InternalServerError", "503",
                                                "ServiceUnavailable"));
                assertOperation(api, "/.well-known/jwks.json", "get", "200", null, null, null,
                                Map.of("401", "Unauthorized", "500", "InternalServerError", "503",
                                                "ServiceUnavailable"));
                JsonNode listSchema = api.path("paths").path("/tenants/membership-requests").path("get")
                                .at("/responses/200/content/application~1json/schema");
                assertThat(listSchema.path("type").asText()).isEqualTo("array");
                assertThat(listSchema.at("/items/$ref").asText())
                                .isEqualTo("#/components/schemas/MembershipRequestResponse");
                assertThat(api.path("paths").path("/.well-known/jwks.json").path("get")
                                .at("/responses/200/content/application~1json/schema/type").asText())
                                .isEqualTo("object");
                assertThat(api.path("paths").path("/auth/refresh").path("post").path("description").asText())
                                .contains("single-use", "remaining non-revoked", "seven days", "seconds");
                assertThat(api.path("paths").path("/auth/logout").path("post").path("description").asText())
                                .contains("expired access token", "tenant");
                assertThat(api.path("paths").path("/tenants/membership-requests").path("get").path("description")
                                .asText())
                                .contains("ADMIN", "MEMBERSHIP_REQUEST_READ", "tenant");
                assertThat(api.path("paths").path("/tenants/membership-requests/{requestId}/approve").path("post")
                                .path("description").asText())
                                .contains("ADMIN", "MEMBERSHIP_REQUEST_APPROVE", "tenant");
        }

        private void assertOperation(JsonNode api, String path, String method, String success, String requestSchema,
                        String responseSchema, String security, Map<String, String> errors) {
                JsonNode operation = api.path("paths").path(path).path(method);
                assertThat(operation.isObject()).as(path).isTrue();
                JsonNode responses = operation.path("responses");
                java.util.Set<String> expected = new java.util.HashSet<>(errors.keySet());
                expected.add(success);
                java.util.Set<String> actual = new java.util.HashSet<>();
                responses.fieldNames().forEachRemaining(actual::add);
                assertThat(actual).as(path).containsExactlyInAnyOrderElementsOf(expected);
                errors.forEach((status, component) -> {
                        assertThat(responses.path(status).path("$ref").asText())
                                        .isEqualTo("#/components/responses/" + component);
                        assertThat(api.path("components").path("responses").path(component).isObject()).isTrue();
                });
                if (requestSchema != null) {
                        assertThat(operation.at("/requestBody/content/application~1json/schema/$ref").asText())
                                        .isEqualTo("#/components/schemas/" + requestSchema);
                        assertThat(api.path("components").path("schemas").path(requestSchema).isObject()).isTrue();
                } else {
                        assertThat(operation.has("requestBody")).isFalse();
                }
                if (responseSchema != null) {
                        assertThat(responses.path(success).at("/content/application~1json/schema/$ref").asText())
                                        .isEqualTo("#/components/schemas/" + responseSchema);
                        assertThat(api.path("components").path("schemas").path(responseSchema).isObject()).isTrue();
                }
                if ("204".equals(success)) {
                        assertThat(responses.path(success).has("content")).isFalse();
                }
                if (security == null) {
                        assertThat(operation.path("security").isMissingNode() || operation.path("security").isEmpty())
                                        .isTrue();
                } else {
                        assertThat(operation.path("security").isArray()).isTrue();
                        assertThat(operation.path("security").size()).isEqualTo(1);
                        assertThat(operation.path("security").get(0).path(security).isArray()).isTrue();
                        assertThat(api.path("components").path("securitySchemes").path(security).isObject()).isTrue();
                }
        }

        @Test
        void documentsSharedContractsInGeneratedOpenApi() throws Exception {
                JsonNode api = objectMapper.readTree(mockMvc.perform(get("/v3/api-docs"))
                                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
                JsonNode schemas = api.at("/components/schemas");
                assertThat(schemas.at("/RegisterRequest/properties/tenantName/maxLength").asInt()).isEqualTo(255);
                assertThat(schemas.at("/RegisterRequest/properties/slug/maxLength").asInt()).isEqualTo(255);
                assertThat(schemas.at("/RegisterRequest/properties/slug/pattern").asText())
                                .isEqualTo("^[a-z0-9]+(?:-[a-z0-9]+)*$");
                assertThat(objectMapper.convertValue(schemas.at("/RegisterRequest/required"), String[].class))
                                .contains("slug", "tenantName");
                assertThat(objectMapper.convertValue(schemas.at("/TenantProvisioningResponse/required"),
                                String[].class))
                                .containsExactlyInAnyOrder("accessToken", "refreshToken", "tokenType", "expiresIn",
                                                "tenantSlug");
                assertThat(api.at("/paths/~1admin~1tenants/post/description").asText())
                                .contains("Tenant names may be repeated", "unique slug", "resource-conflict");
                assertThat(api.at("/paths/~1admin~1tenants/post/responses/409/$ref").asText())
                                .isEqualTo("#/components/responses/Conflict");
                JsonNode auth = schemas.path("AuthResponse");
                assertThat(objectMapper.convertValue(auth.path("required"), String[].class))
                                .containsExactlyInAnyOrder("accessToken", "refreshToken", "tokenType", "expiresIn");
                assertThat(auth.at("/properties/expiresIn/description").asText()).containsIgnoringCase("seconds");
                assertThat(objectMapper.convertValue(auth.at("/properties/tokenType/enum"), String[].class))
                                .containsExactly("Bearer");
                JsonNode problem = schemas.path("ProblemDetail");
                assertThat(objectMapper.convertValue(problem.path("required"), String[].class))
                                .containsExactlyInAnyOrder("type", "title", "status", "detail", "instance", "code");
                for (String field : java.util.List.of("type", "title", "detail", "instance", "code")) {
                        assertThat(problem.at("/properties/" + field + "/type").asText()).isEqualTo("string");
                }
                assertThat(problem.at("/properties/type/format").asText()).isEqualTo("uri-reference");
                assertThat(problem.at("/properties/instance/format").asText()).isEqualTo("uri-reference");
                assertThat(problem.at("/properties/status/type").asText()).isEqualTo("integer");
                assertThat(problem.at("/properties/fieldErrors/type").asText()).isEqualTo("object");
                assertThat(problem.at("/properties/fieldErrors/additionalProperties/type").asText())
                                .isEqualTo("string");
                for (String name : java.util.List.of("BadRequest", "Unauthorized", "Forbidden", "NotFound",
                                "Conflict", "TooManyRequests", "InternalServerError", "ServiceUnavailable")) {
                        JsonNode response = api.at("/components/responses/" + name);
                        assertThat(response.path("description").asText()).isNotBlank();
                        assertThat(response.at("/content/application~1problem+json/schema/$ref").asText())
                                        .isEqualTo("#/components/schemas/ProblemDetail");
                }
                JsonNode retry = api.at("/components/responses/TooManyRequests/headers/Retry-After");
                assertThat(retry.path("description").asText()).containsIgnoringCase("seconds");
                assertThat(retry.at("/schema/type").asText()).isEqualTo("integer");
                assertThat(retry.at("/schema/format").asText()).isEqualTo("int64");
                assertThat(retry.path("description").asText()).containsIgnoringCase("not the remaining window");
                assertThat(api.at("/components/securitySchemes/bearerAuth/type").asText()).isEqualTo("http");
                assertThat(api.at("/components/securitySchemes/bearerAuth/scheme").asText()).isEqualTo("bearer");
                assertThat(api.at("/components/securitySchemes/bearerAuth/bearerFormat").asText()).isEqualTo("JWT");
                assertThat(api.at("/components/securitySchemes/platformAdminToken/type").asText()).isEqualTo("apiKey");
                assertThat(api.at("/components/securitySchemes/platformAdminToken/name").asText())
                                .isEqualTo("X-Admin-Token");
                assertThat(api.at("/components/securitySchemes/platformAdminToken/in").asText()).isEqualTo("header");
                JsonNode second = objectMapper.readTree(mockMvc.perform(get("/v3/api-docs"))
                                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
                assertThat(second).isEqualTo(api);
        }

        @Test
        void returnsCompleteAuthResponsesForRegistrationLoginAndRefresh() throws Exception {
                JsonNode registration = register("admin@acme.test", "AdminSecret123", "Acme");
                JsonNode login = login("acme", "admin@acme.test", "AdminSecret123", status().isOk());
                JsonNode rotated = refresh(login.required("refreshToken").asText(), status().isOk());
                assertThat(registration.required("tenantSlug").asText()).isEqualTo("acme");
                assertThat(login.has("tenantSlug")).isFalse();
                assertThat(rotated.has("tenantSlug")).isFalse();
                assertThat(registration.size()).isEqualTo(5);
                assertThat(login.size()).isEqualTo(4);
                assertThat(rotated.size()).isEqualTo(4);
                for (JsonNode response : java.util.List.of(registration, login, rotated)) {
                        assertThat(response.path("accessToken").asText()).isNotBlank();
                        assertThat(response.path("refreshToken").asText()).isNotBlank();
                        assertThat(response.path("tokenType").asText()).isEqualTo("Bearer");
                        assertThat(response.path("expiresIn").isIntegralNumber()).isTrue();
                        assertThat(response.path("expiresIn").asLong()).isEqualTo(900);
                        assertThat(io.jsonwebtoken.Jwts.parserBuilder().setSigningKey(jwtPublicKey()).build()
                                        .parseClaimsJws(response.path("accessToken").asText()).getBody())
                                        .doesNotContainKey("tenantSlug");
                }
        }

        @Test
        void sharedContractCustomizerIsIdempotentAndPreservesOtherComponents() {
                var api = new io.swagger.v3.oas.models.OpenAPI().components(
                                new io.swagger.v3.oas.models.Components().addSecuritySchemes("existing",
                                                new io.swagger.v3.oas.models.security.SecurityScheme()));
                sharedContractCustomizer.customise(api);
                sharedContractCustomizer.customise(api);
                assertThat(api.getComponents().getSchemas()).containsOnlyKeys("ProblemDetail");
                assertThat(api.getComponents().getResponses()).hasSize(8);
                assertThat(api.getComponents().getSecuritySchemes()).containsOnlyKeys("existing");
        }

        @Test
        void returnsTheSuppliedRequestIdForRequestCorrelation() throws Exception {
                mockMvc.perform(get("/v3/api-docs").header("X-Request-Id", "gateway-request-123"))
                                .andExpect(status().isOk())
                                .andExpect(result -> assertThat(result.getResponse().getHeader("X-Request-Id"))
                                                .isEqualTo("gateway-request-123"));
        }

        @Test
        void exposesPublicJwksForOtherMicroservicesToVerifyTokens() throws Exception {
                mockMvc.perform(get("/.well-known/jwks.json"))
                                .andExpect(status().isOk())
                                .andExpect(result -> assertThat(objectMapper.readTree(
                                                result.getResponse().getContentAsString()).at("/keys/0/kty").asText())
                                                .isEqualTo("RSA"));
        }

        @Test
        void exposesPrometheusMetricsOnlyWithPlatformAdminToken() throws Exception {
                MvcResult missingPlatformToken = mockMvc.perform(get("/actuator/prometheus"))
                                .andExpect(status().isUnauthorized())
                                .andReturn();
                assertThat(missingPlatformToken.getResponse().getHeader("WWW-Authenticate")).isEqualTo("AdminToken");
                assertProblemCode(missingPlatformToken, "invalid-platform-admin-token");
                mockMvc.perform(get("/actuator/prometheus")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN))
                                .andExpect(status().isOk());
        }

        @Test
        void exposesAuthenticationSecurityMetrics() throws Exception {
                register("admin@acme.test", "AdminSecret123", "Acme");
                login("acme", "admin@acme.test", "AdminSecret123", status().isOk());
                login("acme", "admin@acme.test", "wrong-password", status().isUnauthorized());

                mockMvc.perform(get("/actuator/prometheus")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN))
                                .andExpect(status().isOk())
                                .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                                                .contains("auth_logins_success_total", "auth_logins_failed_total",
                                                                "auth_membership_pending"));
        }

        @Test
        void exposesUnauthenticatedLivenessAndReadinessProbes() throws Exception {
                mockMvc.perform(get("/actuator/health/liveness"))
                                .andExpect(status().isOk());
                mockMvc.perform(get("/actuator/health/readiness"))
                                .andExpect(status().isOk());
        }

        @Test
        void createsSeparateTenantsWithTheSameNameAndDifferentEmailDomains() throws Exception {
                register("admin@acme.test", "AdminSecret123", "Acme");
                register("user@gmail.com", "UserSecret123", "Acme", "acme-2");
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(DISTINCT id) FROM tenant WHERE name = ?",
                                Integer.class, "Acme")).isEqualTo(2);
                login("acme-2", "user@gmail.com", "UserSecret123", status().isOk());
                login("acme", "user@gmail.com", "UserSecret123", status().isUnauthorized());
        }

        @Test
        void keepsMembershipRequestsIsolatedWhenTenantNamesMatch() throws Exception {
                JsonNode first = register("first@acme.test", "Password123", "Acme");
                JsonNode second = register("second@acme.test", "Password123", "Acme", "acme-2");
                MvcResult submitted = mockMvc.perform(post("/auth/membership-requests")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of("tenantSlug", "acme-2",
                                                "email", "member@acme.test", "password", "Password123"))))
                                .andExpect(status().isAccepted()).andReturn();
                String requestId = objectMapper.readTree(submitted.getResponse().getContentAsString()).required("id")
                                .asText();
                mockMvc.perform(post("/tenants/membership-requests/{id}/approve", requestId)
                                .header("Authorization", "Bearer " + first.required("accessToken").asText()))
                                .andExpect(status().isNotFound());
                mockMvc.perform(post("/tenants/membership-requests/{id}/approve", requestId)
                                .header("Authorization", "Bearer " + second.required("accessToken").asText()))
                                .andExpect(status().isNoContent());
                login("acme-2", "member@acme.test", "Password123", status().isOk());
                login("acme", "member@acme.test", "Password123", status().isUnauthorized());
        }

        @Test
        void createsUsersOnlyAfterTheirMembershipRequestIsApprovedByATenantAdmin() throws Exception {
                JsonNode admin = register("admin@acme.test", "AdminSecret123", "Acme");
                String adminAccessToken = admin.required("accessToken").asText();

                MvcResult requestResult = mockMvc.perform(post("/auth/membership-requests")
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "tenantSlug", "acme",
                                                "email", "member@example.test",
                                                "password", "MemberSecret123")))))
                                .andExpect(status().isAccepted())
                                .andReturn();
                JsonNode membershipRequest = objectMapper.readTree(requestResult.getResponse().getContentAsString());
                String requestId = membershipRequest.required("id").asText();

                String storedPassword = jdbcTemplate.queryForObject(
                                "SELECT password FROM membership_request WHERE id = ?::uuid",
                                String.class,
                                requestId);
                assertThat(storedPassword).startsWith("$2").isNotEqualTo("MemberSecret123");

                JsonNode pendingMemberLogin = login("acme", "member@example.test", "MemberSecret123",
                                status().isUnauthorized());
                assertThat(pendingMemberLogin.required("code").asText()).isEqualTo("invalid-credentials");
                assertThat(pendingMemberLogin.required("detail").asText())
                                .isEqualTo("The supplied credentials are invalid.");

                mockMvc.perform(get("/tenants/membership-requests")
                                .header("Authorization", "Bearer " + adminAccessToken))
                                .andExpect(status().isOk())
                                .andExpect(result -> assertThat(objectMapper.readTree(
                                                result.getResponse().getContentAsString()))
                                                .extracting(node -> node.required("id").asText())
                                                .containsExactly(requestId));

                mockMvc.perform(post("/tenants/membership-requests/{requestId}/approve", requestId)
                                .header("Authorization", "Bearer " + adminAccessToken))
                                .andExpect(status().isNoContent());

                JsonNode member = login("acme", "member@example.test", "MemberSecret123", status().isOk());
                String memberAccessToken = member.required("accessToken").asText();
                mockMvc.perform(get("/api/user").header("Authorization", "Bearer " + memberAccessToken))
                                .andExpect(status().isOk());
                mockMvc.perform(get("/api/admin").header("Authorization", "Bearer " + memberAccessToken))
                                .andExpect(status().isForbidden());
                MvcResult forbidden = mockMvc.perform(get("/tenants/membership-requests")
                                .header("Authorization", "Bearer " + memberAccessToken))
                                .andExpect(status().isForbidden()).andReturn();
                assertDocumentedProblem(openApi(), "/tenants/membership-requests", "get", forbidden, 403,
                                "access-denied", false);
        }

        @Test
        void rejectsDuplicateMembershipRequests() throws Exception {
                register("admin@acme.test", "AdminSecret123", "Acme");
                String body = requireNonNull(objectMapper.writeValueAsString(Map.of(
                                "tenantSlug", "acme",
                                "email", "member@example.test",
                                "password", "MemberSecret123")));

                mockMvc.perform(post("/auth/membership-requests")
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(body))
                                .andExpect(status().isAccepted());
                MvcResult duplicateRequest = mockMvc.perform(post("/auth/membership-requests")
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(body))
                                .andExpect(status().isConflict())
                                .andReturn();
                assertProblemCode(duplicateRequest, "membership-request-already-exists");
                assertDocumentedProblem(openApi(), "/auth/membership-requests", "post", duplicateRequest, 409,
                                "membership-request-already-exists", false);
        }

        @Test
        void preventsAnAdminFromApprovingAnotherTenantsMembershipRequest() throws Exception {
                JsonNode acmeAdmin = register("admin@acme.test", "AdminSecret123", "Acme");
                JsonNode betaAdmin = register("admin@beta.test", "BetaSecret123", "Beta");

                MvcResult requestResult = mockMvc.perform(post("/auth/membership-requests")
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "tenantSlug", "acme",
                                                "email", "member@example.test",
                                                "password", "MemberSecret123")))))
                                .andExpect(status().isAccepted())
                                .andReturn();
                String requestId = objectMapper.readTree(requestResult.getResponse().getContentAsString())
                                .required("id").asText();

                MvcResult crossTenantApproval = mockMvc
                                .perform(post("/tenants/membership-requests/{requestId}/approve", requestId)
                                                .header("Authorization",
                                                                "Bearer " + betaAdmin.required("accessToken").asText()))
                                .andExpect(status().isNotFound())
                                .andReturn();
                assertProblemCode(crossTenantApproval, "membership-request-not-found");
                assertDocumentedProblem(openApi(), "/tenants/membership-requests/{requestId}/approve", "post",
                                crossTenantApproval, 404, "membership-request-not-found", false);

                mockMvc.perform(get("/tenants/membership-requests")
                                .header("Authorization", "Bearer " + acmeAdmin.required("accessToken").asText()))
                                .andExpect(status().isOk())
                                .andExpect(result -> assertThat(objectMapper.readTree(
                                                result.getResponse().getContentAsString()))
                                                .extracting(node -> node.required("id").asText())
                                                .containsExactly(requestId));
        }

        @Test
        void rejectsLoginAndExistingJwtAfterAUserIsDisabled() throws Exception {
                JsonNode admin = register("admin@acme.test", "AdminSecret123", "Acme");
                String accessToken = admin.required("accessToken").asText();

                jdbcTemplate.update("UPDATE users SET enabled = false WHERE email = ?", "admin@acme.test");

                login("acme", "admin@acme.test", "AdminSecret123", status().isUnauthorized());
                mockMvc.perform(get("/api/admin").header("Authorization", "Bearer " + accessToken))
                                .andExpect(status().isUnauthorized());
        }

        @Test
        void limitsRepeatedFailedLoginAttempts() throws Exception {
                register("admin@acme.test", "AdminSecret123", "Acme");

                for (int attempt = 0; attempt < 5; attempt++) {
                        login("acme", "admin@acme.test", "wrong-password", status().isUnauthorized());
                }

                MvcResult result = mockMvc.perform(post("/auth/login")
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "tenantSlug", "acme",
                                                "email", "admin@acme.test",
                                                "password", "wrong-password")))))
                                .andExpect(status().isTooManyRequests())
                                .andReturn();

                assertThat(result.getResponse().getHeader("Retry-After")).isEqualTo("60");
                JsonNode api = openApi();
                assertDocumentedProblem(api, "/auth/login", "post", result, 429, "rate-limit-exceeded", false);
                assertThat(api.at("/components/responses/TooManyRequests/headers/Retry-After/schema/type").asText())
                                .isEqualTo("integer");
        }

        private JsonNode login(@NonNull String tenantSlug, @NonNull String email, @NonNull String password,
                        @NonNull ResultMatcher expectedStatus) throws Exception {
                MvcResult result = mockMvc.perform(post("/auth/login")
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "tenantSlug", tenantSlug,
                                                "email", email,
                                                "password", password)))))
                                .andExpect(expectedStatus)
                                .andReturn();
                return objectMapper.readTree(result.getResponse().getContentAsString());
        }

        private void assertProblemCode(MvcResult result, String expectedCode) throws Exception {
                String contentType = requireNonNull(result.getResponse().getContentType());
                assertThat(MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(MediaType.parseMediaType(contentType)))
                                .isTrue();
                assertThat(objectMapper.readTree(result.getResponse().getContentAsString())
                                .required("code").asText()).isEqualTo(expectedCode);
        }
}
