package com.auth.authservice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import com.auth.authservice.entity.User;
import com.auth.authservice.repository.RoleRepository;
import com.auth.authservice.repository.TenantRepository;
import com.auth.authservice.repository.UserRepository;
import com.auth.authservice.service.JwtService;
import com.auth.authservice.support.TestRedisContainer;
import com.auth.authservice.support.TestSecurityProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@Testcontainers
@SpringBootTest(properties = {
                "management.defaults.metrics.export.enabled=true",
                "server.servlet.context-path=/identity"
})
@ActiveProfiles("test")
@AutoConfigureMockMvc
class ContextPathSecurityIntegrationTest {
        private static final String CONTEXT_PATH = "/identity";
        private static final String PLATFORM_TOKEN = TestSecurityProperties.PLATFORM_ADMIN_TOKEN;

        @SuppressWarnings("resource")
        @Container
        static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
                        .withDatabaseName("authservice-context-path")
                        .withUsername("auth")
                        .withPassword("auth");

        @Container
        static final GenericContainer<?> REDIS = TestRedisContainer.create();

        @Autowired
        private MockMvc mockMvc;
        @Autowired
        private ObjectMapper objectMapper;
        @Autowired
        private JdbcTemplate jdbcTemplate;
        @Autowired
        private TenantRepository tenantRepository;
        @Autowired
        private RoleRepository roleRepository;
        @Autowired
        private UserRepository userRepository;
        @Autowired
        private JwtService jwtService;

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
        void cleanState() throws Exception {
                jdbcTemplate.execute("TRUNCATE TABLE refresh_token, user_roles, users, tenant CASCADE");
                TestRedisContainer.flushDb(REDIS);
        }

        @Test
        void appliesPlatformAuthenticationAndAuthorizationWithContextPath() throws Exception {
                JsonNode tenantAdmin = createTenant("admin@acme.test", "Acme");
                String tenantAdminToken = tenantAdmin.required("accessToken").asText();
                String userToken = createUserAccessToken();
                Integer tenantsBeforeRejections = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant",
                                Integer.class);
                Integer usersBeforeRejections = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM users",
                                Integer.class);

                mockMvc.perform(post("/identity/auth/register").contextPath(CONTEXT_PATH)
                                .header("Authorization", "Bearer " + tenantAdminToken)
                                .contentType(MediaType.APPLICATION_JSON).content(tenantBody("Legacy")))
                                .andExpect(status().isNotFound());

                assertPlatformProblem(post("/identity/admin/tenants").contextPath(CONTEXT_PATH)
                                .header("Authorization", "Bearer " + tenantAdminToken)
                                .contentType(MediaType.APPLICATION_JSON).content(tenantBody("Beta")));
                assertPlatformProblem(post("/identity/admin/tenants").contextPath(CONTEXT_PATH)
                                .header("Authorization", "Bearer " + userToken)
                                .contentType(MediaType.APPLICATION_JSON).content(tenantBody("Gamma")));
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant", Integer.class))
                                .isEqualTo(tenantsBeforeRejections);
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM users", Integer.class))
                                .isEqualTo(usersBeforeRejections);

                mockMvc.perform(get("/identity/actuator/prometheus").contextPath(CONTEXT_PATH))
                                .andExpect(status().isUnauthorized())
                                .andExpect(result -> assertThat(result.getResponse().getHeader("WWW-Authenticate"))
                                                .isEqualTo("AdminToken"));
                mockMvc.perform(get("/identity/actuator/prometheus").contextPath(CONTEXT_PATH)
                                .header("X-Admin-Token", PLATFORM_TOKEN))
                                .andExpect(status().isOk());
        }

        @Test
        void rejectsMissingAndIncorrectPlatformCredentialsWithContextPath() throws Exception {
                assertPlatformProblem(post("/identity/admin/tenants").contextPath(CONTEXT_PATH)
                                .contentType(MediaType.APPLICATION_JSON).content(tenantBody("Acme")));
                assertPlatformProblem(post("/identity/admin/tenants").contextPath(CONTEXT_PATH)
                                .header("X-Admin-Token", "incorrect-token")
                                .contentType(MediaType.APPLICATION_JSON).content(tenantBody("Acme")));
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM tenant", Integer.class)).isZero();
                assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM users", Integer.class)).isZero();
        }

        @Test
        void preservesRateLimitingAndPublicEndpointsWithContextPath() throws Exception {
                for (int attempt = 0; attempt < 5; attempt++) {
                        mockMvc.perform(post("/identity/auth/login").contextPath(CONTEXT_PATH)
                                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                                        .andExpect(status().isBadRequest());
                }
                MvcResult limited = mockMvc.perform(post("/identity/auth/login").contextPath(CONTEXT_PATH)
                                .contentType(MediaType.APPLICATION_JSON).content("{}"))
                                .andExpect(status().isTooManyRequests())
                                .andReturn();
                assertThat(limited.getResponse().getHeader("Retry-After")).isEqualTo("60");
                assertThat(objectMapper.readTree(limited.getResponse().getContentAsString()).required("code").asText())
                                .isEqualTo("rate-limit-exceeded");

                mockMvc.perform(post("/identity/auth/membership-requests").contextPath(CONTEXT_PATH)
                                .contentType(MediaType.APPLICATION_JSON).content("{}"))
                                .andExpect(status().isBadRequest());
        }

        @Test
        void doesNotMatchSimilarPathsAsPlatformEndpoints() throws Exception {
                MvcResult result = mockMvc.perform(post("/identity/admin/tenants-extra").contextPath(CONTEXT_PATH)
                                .header("X-Admin-Token", PLATFORM_TOKEN)
                                .contentType(MediaType.APPLICATION_JSON).content(tenantBody("Acme")))
                                .andExpect(status().isUnauthorized())
                                .andReturn();
                assertThat(objectMapper.readTree(result.getResponse().getContentAsString()).required("code").asText())
                                .isEqualTo("unauthorized");
        }

        private JsonNode createTenant(String email, String tenantName) throws Exception {
                MvcResult result = mockMvc.perform(post("/identity/admin/tenants").contextPath(CONTEXT_PATH)
                                .header("X-Admin-Token", PLATFORM_TOKEN)
                                .contentType(MediaType.APPLICATION_JSON).content(tenantBody(tenantName, email)))
                                .andExpect(status().isCreated())
                                .andReturn();
                return objectMapper.readTree(result.getResponse().getContentAsString());
        }

        private String createUserAccessToken() {
                User user = new User();
                user.setEmail("user@acme.test");
                user.setPassword("unused");
                user.setTenantId(tenantRepository.findBySlug("acme").orElseThrow().getId());
                user.setRoles(Set.of(roleRepository.findByName("USER").orElseThrow()));
                return jwtService.generateToken(userRepository.save(user));
        }

        private void assertPlatformProblem(
                        org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder request)
                        throws Exception {
                MvcResult result = mockMvc.perform(request).andExpect(status().isUnauthorized()).andReturn();
                assertThat(result.getResponse().getContentType()).startsWith(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
                assertThat(objectMapper.readTree(result.getResponse().getContentAsString()).required("code").asText())
                                .isEqualTo("invalid-platform-admin-token");
        }

        private String tenantBody(String tenantName) throws Exception {
                return tenantBody(tenantName, "admin@" + tenantName.toLowerCase() + ".test");
        }

        private String tenantBody(String tenantName, String email) throws Exception {
                return objectMapper.writeValueAsString(Map.of(
                                "email", email,
                                "password", "AdminSecret123",
                                "tenantName", tenantName,
                                "slug", tenantName.toLowerCase(java.util.Locale.ROOT)));
        }
}
