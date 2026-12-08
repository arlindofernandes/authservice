package com.auth.authservice;

import static java.util.Objects.requireNonNull;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultMatcher;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.auth.authservice.support.TestSecurityProperties;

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

        @SuppressWarnings("resource")
        @Container
        static final GenericContainer<?> REDIS = new GenericContainer<>(DockerImageName.parse("redis:7-alpine"))
                        .withExposedPorts(6379);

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
        void cleanDatabase() {
                jdbcTemplate.execute(
                                "TRUNCATE TABLE refresh_token, user_roles, users, tenant CASCADE");

                var connectionFactory = requireNonNull(
                                redisTemplate.getConnectionFactory(),
                                "RedisConnectionFactory não está configurada");

                try (var connection = connectionFactory.getConnection()) {
                        connection.serverCommands().flushDb();
                }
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

        private JsonNode register(@NonNull String email, @NonNull String password, @NonNull String tenantName)
                        throws Exception {
                MvcResult result = mockMvc.perform(post("/admin/tenants")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                .contentType("application/json")
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "email", email,
                                                "password", password,
                                                "tenantName", tenantName)))))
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
        void preventsRegistrationInAnExistingTenant() throws Exception {
                register(
                                "admin@company.test",
                                "Password123",
                                "Acme");

                mockMvc.perform(post("/admin/tenants")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "email", "admin@company.test",
                                                "password", "Password123",
                                                "tenantName", "Acme")))))
                                .andExpect(status().isConflict());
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
        void documentsProductionOperationsAndTheirResponses() throws Exception {
                JsonNode api = objectMapper.readTree(mockMvc.perform(get("/v3/api-docs"))
                                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
                assertThat(api.at("/info/description").asText()).contains("X-Request-Id", "128", "generated");
                assertOperation(api, "/auth/login", "post", "200", "LoginRequest", "AuthResponse", null,
                                Map.of("400", "BadRequest", "401", "Unauthorized", "429", "TooManyRequests", "500", "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/auth/refresh", "post", "200", "RefreshRequest", "AuthResponse", null,
                                Map.of("400", "BadRequest", "401", "Unauthorized", "429", "TooManyRequests", "500", "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/auth/membership-requests", "post", "202", "MembershipRequestCreateRequest", "MembershipRequestResponse", null,
                                Map.of("400", "BadRequest", "401", "Unauthorized", "409", "Conflict", "429", "TooManyRequests", "500", "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/auth/logout", "post", "204", "RefreshRequest", null, "bearerAuth",
                                Map.of("400", "BadRequest", "401", "Unauthorized", "500", "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/admin/tenants", "post", "201", "RegisterRequest", "AuthResponse", "platformAdminToken",
                                Map.of("400", "BadRequest", "401", "Unauthorized", "409", "Conflict", "429", "TooManyRequests", "500", "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/tenants/membership-requests", "get", "200", null, null, "bearerAuth",
                                Map.of("401", "Unauthorized", "403", "Forbidden", "500", "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/tenants/membership-requests/{requestId}/approve", "post", "204", null, null, "bearerAuth",
                                Map.of("400", "BadRequest", "401", "Unauthorized", "403", "Forbidden", "404", "NotFound", "409", "Conflict", "500", "InternalServerError", "503", "ServiceUnavailable"));
                assertOperation(api, "/.well-known/jwks.json", "get", "200", null, null, null,
                                Map.of("401", "Unauthorized", "500", "InternalServerError", "503", "ServiceUnavailable"));
                JsonNode listSchema = api.path("paths").path("/tenants/membership-requests").path("get")
                                .at("/responses/200/content/application~1json/schema");
                assertThat(listSchema.path("type").asText()).isEqualTo("array");
                assertThat(listSchema.at("/items/$ref").asText()).isEqualTo("#/components/schemas/MembershipRequestResponse");
                assertThat(api.path("paths").path("/.well-known/jwks.json").path("get")
                                .at("/responses/200/content/application~1json/schema/type").asText()).isEqualTo("object");
                assertThat(api.path("paths").path("/auth/refresh").path("post").path("description").asText())
                                .contains("single-use", "remaining non-revoked", "seven days", "seconds");
                assertThat(api.path("paths").path("/auth/logout").path("post").path("description").asText())
                                .contains("expired access token", "tenant");
                assertThat(api.path("paths").path("/tenants/membership-requests").path("get").path("description").asText())
                                .contains("ADMIN", "MEMBERSHIP_REQUEST_READ", "tenant");
                assertThat(api.path("paths").path("/tenants/membership-requests/{requestId}/approve").path("post").path("description").asText())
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
                        assertThat(responses.path(status).path("$ref").asText()).isEqualTo("#/components/responses/" + component);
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
                        assertThat(operation.path("security").isMissingNode() || operation.path("security").isEmpty()).isTrue();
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
                assertThat(problem.at("/properties/fieldErrors/additionalProperties/type").asText()).isEqualTo("string");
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
                assertThat(api.at("/components/securitySchemes/platformAdminToken/name").asText()).isEqualTo("X-Admin-Token");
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
                for (JsonNode response : java.util.List.of(registration, login, rotated)) {
                        assertThat(response.path("accessToken").asText()).isNotBlank();
                        assertThat(response.path("refreshToken").asText()).isNotBlank();
                        assertThat(response.path("tokenType").asText()).isEqualTo("Bearer");
                        assertThat(response.path("expiresIn").isIntegralNumber()).isTrue();
                        assertThat(response.path("expiresIn").asLong()).isEqualTo(900);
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
        void preventsRegistrationInAnExistingTenantWithAnotherEmailDomain() throws Exception {
                register("admin@acme.test", "AdminSecret123", "Acme");

                mockMvc.perform(post("/admin/tenants")
                                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                                .contentType(requireNonNull(MediaType.APPLICATION_JSON))
                                .content(requireNonNull(objectMapper.writeValueAsString(Map.of(
                                                "email", "user@gmail.com",
                                                "password", "UserSecret123",
                                                "tenantName", "Acme")))))
                                .andExpect(status().isConflict());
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
                mockMvc.perform(get("/tenants/membership-requests")
                                .header("Authorization", "Bearer " + memberAccessToken))
                                .andExpect(status().isForbidden());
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

                MvcResult crossTenantApproval = mockMvc.perform(post("/tenants/membership-requests/{requestId}/approve", requestId)
                                .header("Authorization", "Bearer " + betaAdmin.required("accessToken").asText()))
                                .andExpect(status().isNotFound())
                                .andReturn();
                assertProblemCode(crossTenantApproval, "membership-request-not-found");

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
