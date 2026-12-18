package com.auth.authservice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import javax.sql.DataSource;

import org.flywaydb.core.Flyway;
import org.flywaydb.database.postgresql.PostgreSQLConfigurationExtension;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

import com.auth.authservice.entity.Tenant;
import com.auth.authservice.support.TestRedisContainer;
import com.auth.authservice.support.TestSecurityProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@Testcontainers
@SpringBootTest(properties = { "management.tracing.export.otlp.enabled=false",
        "management.otlp.metrics.export.enabled=false" })
@ActiveProfiles({ "test", "prod" })
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class PostgresLeastPrivilegeIntegrationTest {
    private static final String RUNTIME = "auth_app";
    private static final String MIGRATOR = "auth_migrator";
    private static final String RUNTIME_PASSWORD = "runtime-test-only";
    private static final String MIGRATOR_PASSWORD = "migration-test-only";

    // The Testcontainers JUnit extension manages the lifecycle of these containers.
    @SuppressWarnings("resource")
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("auth_test").withUsername("auth_admin").withPassword("administrator-test-only")
            .withEnv("DB_USER", RUNTIME).withEnv("DB_PASSWORD", RUNTIME_PASSWORD)
            .withEnv("FLYWAY_USER", MIGRATOR).withEnv("FLYWAY_PASSWORD", MIGRATOR_PASSWORD)
            .withCopyFileToContainer(MountableFile.forHostPath("docker/postgres/10-provision.sh", 0755),
                    "/docker-entrypoint-initdb.d/10-provision.sh");

    @Container
    static final GenericContainer<?> REDIS = TestRedisContainer.create();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        TestSecurityProperties.register(registry);
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", () -> RUNTIME);
        registry.add("spring.datasource.password", () -> RUNTIME_PASSWORD);
        registry.add("spring.flyway.user", () -> MIGRATOR);
        registry.add("spring.flyway.password", () -> MIGRATOR_PASSWORD);
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @Autowired
    DataSource dataSource;
    @Autowired
    MockMvc mvc;
    @Autowired
    ObjectMapper mapper;
    @Autowired
    Flyway flyway;

    private Connection connect(String user, String password) throws SQLException {
        return DriverManager.getConnection(POSTGRES.getJdbcUrl(), user, password);
    }

    @Test
    void verifiesMigrationsOwnershipAndPrivileges() throws Exception {
        assertThat(flyway.getConfiguration().getConfigurationExtension(PostgreSQLConfigurationExtension.class)
                .isTransactionalLock()).isFalse();
        try (var runtime = dataSource.getConnection(); var admin = connect("auth_admin", POSTGRES.getPassword())) {
            assertThat(scalar(runtime, "select current_user")).isEqualTo(RUNTIME);
            assertThat(scalar(admin,
                    "select count(*)::text from auth_flyway.flyway_schema_history where version is not null and success"))
                    .isEqualTo("9");
            assertThat(scalar(admin,
                    "select count(*)::text from auth_flyway.flyway_schema_history where version is not null and installed_by = 'auth_migrator'"))
                    .isEqualTo("9");
            assertThat(
                    scalar(admin, "select tableowner from pg_tables where schemaname='public' and tablename='users'"))
                    .isEqualTo(MIGRATOR);
            assertThat(scalar(admin,
                    "select count(*)::text from pg_roles where rolname in ('auth_app','auth_migrator') and (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls)"))
                    .isEqualTo("0");
            assertThat(scalar(admin,
                    "select count(*)::text from pg_auth_members m join pg_roles r on m.member=r.oid where r.rolname in ('auth_app','auth_migrator')"))
                    .isEqualTo("0");
            for (String table : new String[] { "role", "permission", "role_permissions" }) {
                assertThat(scalar(runtime, "select count(*)::text from public." + table)).isNotNull();
                for (String command : new String[] { "INSERT INTO public." + table + " DEFAULT VALUES",
                        "UPDATE public." + table + " SET "
                                + (table.equals("role_permissions") ? "role_id=role_id" : "name=name"),
                        "DELETE FROM public." + table, "TRUNCATE public." + table,
                        "ALTER TABLE public." + table + " ADD COLUMN denied int", "DROP TABLE public." + table }) {
                    assertThatThrownBy(() -> {
                        try (var statement = runtime.createStatement()) {
                            statement.execute(command);
                        }
                    })
                            .as(command).isInstanceOfSatisfying(SQLException.class,
                                    ex -> assertThat(ex.getSQLState()).isEqualTo("42501"));
                }
            }
            for (String sql : new String[] {
                    "CREATE DATABASE denied_db", "CREATE ROLE denied_role", "ALTER ROLE auth_app SUPERUSER",
                    "SET ROLE auth_admin", "SET ROLE auth_migrator", "CREATE SCHEMA denied_schema",
                    "CREATE TABLE public.denied_table (id int)", "CREATE TEMP TABLE denied_temp (id int)",
                    "ALTER TABLE public.users ADD COLUMN denied int", "DROP TABLE public.users",
                    "ALTER TABLE public.users OWNER TO auth_app",
                    "UPDATE auth_flyway.flyway_schema_history SET success=false",
                    "DELETE FROM auth_flyway.flyway_schema_history", "DROP TABLE auth_flyway.flyway_schema_history",
                    "CREATE TABLE auth_flyway.flyway_schema_history (id int)" }) {
                assertThatThrownBy(() -> {
                    try (var stmt = runtime.createStatement()) {
                        stmt.execute(sql);
                    }
                })
                        .as(sql).isInstanceOfSatisfying(SQLException.class,
                                ex -> assertThat(ex.getSQLState()).isEqualTo("42501"));
            }
        }
        try (var migrator = connect(MIGRATOR, MIGRATOR_PASSWORD); var runtime = dataSource.getConnection()) {
            assertThat(scalar(migrator, "select current_user")).isEqualTo(MIGRATOR);
            try (var stmt = migrator.createStatement()) {
                stmt.execute("CREATE SEQUENCE public.privilege_probe_seq");
                stmt.execute(
                        "CREATE TABLE public.privilege_probe (id bigint primary key default nextval('public.privilege_probe_seq'))");
            }
            try {
                assertThatThrownBy(
                        () -> scalar(runtime, "insert into public.privilege_probe default values returning id::text"))
                        .isInstanceOfSatisfying(SQLException.class,
                                ex -> assertThat(ex.getSQLState()).isEqualTo("42501"));
                assertThatThrownBy(() -> scalar(runtime, "select nextval('public.privilege_probe_seq')::text"))
                        .isInstanceOfSatisfying(SQLException.class,
                                ex -> assertThat(ex.getSQLState()).isEqualTo("42501"));
                try (var stmt = migrator.createStatement()) {
                    stmt.execute("GRANT SELECT, INSERT ON public.privilege_probe TO auth_app");
                    stmt.execute("GRANT USAGE ON SEQUENCE public.privilege_probe_seq TO auth_app");
                }
                assertThat(scalar(runtime, "insert into public.privilege_probe default values returning id::text"))
                        .isEqualTo("1");
                assertThat(scalar(migrator,
                        "select tableowner from pg_tables where schemaname='public' and tablename='privilege_probe'"))
                        .isEqualTo(MIGRATOR);
                assertThatThrownBy(() -> {
                    try (var statement = runtime.createStatement()) {
                        statement.execute("DROP TABLE public.privilege_probe");
                    }
                })
                        .isInstanceOf(SQLException.class);
            } finally {
                try (var stmt = migrator.createStatement()) {
                    stmt.execute("DROP TABLE public.privilege_probe");
                    stmt.execute("DROP SEQUENCE public.privilege_probe_seq");
                }
            }
        }
    }

    private String scalar(Connection connection, String sql) throws SQLException {
        try (var statement = connection.createStatement(); var rows = statement.executeQuery(sql)) {
            rows.next();
            return rows.getString(1);
        }
    }

    @Test
    void preservesTenantColumnConstraints() throws Exception {
        assertThat(Tenant.class.getMethods()).noneMatch(method -> method.getName().equals("setId"));
        assertThat(Tenant.class.getDeclaredField("slug").getAnnotation(jakarta.persistence.Column.class).updatable())
                .isFalse();
        Tenant tenant = new Tenant();
        tenant.setSlug("original");
        assertThatThrownBy(() -> tenant.setSlug("changed")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> tenant.setSlug(null)).isInstanceOf(IllegalStateException.class);
        assertThat(tenant.getSlug()).isEqualTo("original");
        assertThatThrownBy(() -> {
            try (var runtime = dataSource.getConnection(); var statement = runtime.createStatement()) {
                statement.execute("UPDATE tenant SET id = gen_random_uuid()");
            }
        }).isInstanceOfSatisfying(SQLException.class, ex -> assertThat(ex.getSQLState()).isEqualTo("42501"));
        assertThatThrownBy(() -> insertTenant(null, "valid-slug"))
                .isInstanceOfSatisfying(SQLException.class, ex -> assertThat(ex.getSQLState()).isEqualTo("23502"));
        assertThatThrownBy(() -> insertTenant("Valid name", null))
                .isInstanceOfSatisfying(SQLException.class, ex -> assertThat(ex.getSQLState()).isEqualTo("23502"));
        assertThatThrownBy(() -> insertTenant("x".repeat(256), "valid-slug"))
                .isInstanceOfSatisfying(SQLException.class, ex -> assertThat(ex.getSQLState()).isEqualTo("22001"));
        assertThatThrownBy(() -> insertTenant("Valid name", "x".repeat(256)))
                .isInstanceOfSatisfying(SQLException.class, ex -> assertThat(ex.getSQLState()).isEqualTo("22001"));
    }

    private void insertTenant(String name, String slug) throws SQLException {
        try (var runtime = dataSource.getConnection();
                var insert = runtime.prepareStatement(
                        "INSERT INTO tenant(id, name, domain, slug) VALUES (?, ?, ?, ?)")) {
            insert.setObject(1, UUID.randomUUID());
            insert.setString(2, name);
            insert.setString(3, "valid.test");
            insert.setString(4, slug);
            insert.executeUpdate();
        }
    }

    @Test
    void rollsBackProvisioningWhenRoleCreationFails() throws Exception {
        var result = POSTGRES.execInContainer("sh", "-c",
                "DB_USER=rollback_probe FLYWAY_USER=auth_migrator sh /docker-entrypoint-initdb.d/10-provision.sh");
        assertThat(result.getExitCode()).isNotZero();
        assertThat(result.getStderr()).contains("auth_migrator", "already exists");
        try (var admin = connect("auth_admin", POSTGRES.getPassword())) {
            assertThat(scalar(admin, "select count(*)::text from pg_roles where rolname='rollback_probe'"))
                    .isEqualTo("0");
        }
    }

    @Test
    void upgradesAnExistingV8DatabaseWithoutLosingData() throws Exception {
        try (var admin = connect("auth_admin", POSTGRES.getPassword()); var stmt = admin.createStatement()) {
            stmt.execute("CREATE DATABASE auth_upgrade");
            stmt.execute("REVOKE ALL ON DATABASE auth_upgrade FROM PUBLIC");
            stmt.execute("GRANT CONNECT ON DATABASE auth_upgrade TO auth_app, auth_migrator");
        }
        String url = POSTGRES.getJdbcUrl().replace("/auth_test", "/auth_upgrade");
        try (var admin = DriverManager.getConnection(url, "auth_admin", POSTGRES.getPassword());
                var stmt = admin.createStatement()) {
            stmt.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC");
            stmt.execute("CREATE EXTENSION pgcrypto WITH SCHEMA public");
            stmt.execute("ALTER SCHEMA public OWNER TO auth_migrator");
            stmt.execute("CREATE SCHEMA auth_flyway AUTHORIZATION auth_migrator");
            stmt.execute("GRANT USAGE ON SCHEMA public TO auth_app");
            stmt.execute(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE auth_migrator IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO auth_app");
            stmt.execute(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE auth_migrator IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO auth_app");
        }
        var configuration = Flyway.configure().dataSource(url, MIGRATOR, MIGRATOR_PASSWORD)
                .defaultSchema("auth_flyway").schemas("auth_flyway").createSchemas(false)
                .locations("classpath:db/migration").placeholders(Map.of("auth_runtime_role", RUNTIME));
        configuration.target("8").load().migrate();
        try (var migrator = DriverManager.getConnection(url, MIGRATOR, MIGRATOR_PASSWORD);
                var stmt = migrator.createStatement()) {
            stmt.execute(
                    "INSERT INTO public.tenant(name, domain, slug) VALUES ('Upgrade test', 'upgrade.test', 'upgrade-test')");
            stmt.execute("CREATE TABLE public.existing_probe (id int)");
            stmt.execute("CREATE SEQUENCE public.existing_probe_seq");
        }
        try (var runtime = DriverManager.getConnection(url, RUNTIME, RUNTIME_PASSWORD)) {
            assertThat(scalar(runtime, "select has_table_privilege(current_user, 'public.role', 'UPDATE')::text"))
                    .isEqualTo("true");
            assertThat(scalar(runtime,
                    "select has_table_privilege(current_user, 'public.existing_probe', 'SELECT')::text"))
                    .isEqualTo("true");
            assertThat(scalar(runtime,
                    "select has_sequence_privilege(current_user, 'public.existing_probe_seq', 'USAGE')::text"))
                    .isEqualTo("true");
        }
        configuration.target("9").load().migrate();
        try (var runtime = DriverManager.getConnection(url, RUNTIME, RUNTIME_PASSWORD)) {
            assertThat(scalar(runtime, "select count(*)::text from public.tenant where slug='upgrade-test'"))
                    .isEqualTo("1");
            assertThat(scalar(runtime, "select has_table_privilege(current_user, 'public.role', 'UPDATE')::text"))
                    .isEqualTo("false");
            assertThatThrownBy(() -> scalar(runtime, "select count(*)::text from public.existing_probe"))
                    .isInstanceOfSatisfying(SQLException.class, ex -> assertThat(ex.getSQLState()).isEqualTo("42501"));
            assertThatThrownBy(() -> scalar(runtime, "select nextval('public.existing_probe_seq')::text"))
                    .isInstanceOfSatisfying(SQLException.class, ex -> assertThat(ex.getSQLState()).isEqualTo("42501"));
        }
        try (var migrator = DriverManager.getConnection(url, MIGRATOR, MIGRATOR_PASSWORD);
                var stmt = migrator.createStatement()) {
            assertThat(scalar(migrator,
                    "select count(*)::text from auth_flyway.flyway_schema_history where version is not null and success"))
                    .isEqualTo("9");
            stmt.execute("CREATE TABLE public.upgrade_probe (id int)");
            try (var runtime = DriverManager.getConnection(url, RUNTIME, RUNTIME_PASSWORD)) {
                assertThatThrownBy(() -> {
                    try (var statement = runtime.createStatement()) {
                        statement.execute("SELECT * FROM public.upgrade_probe");
                    }
                })
                        .isInstanceOfSatisfying(SQLException.class,
                                ex -> assertThat(ex.getSQLState()).isEqualTo("42501"));
            }
        }
    }

    @Test
    void authenticatesAndRotatesTokensWithRuntimeRole() throws Exception {
        var registration = mvc
                .perform(post("/admin/tenants").header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                        .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(Map.of(
                                "tenantName", "Privilege Test", "slug", "privilege-test", "email",
                                "admin@privilege.test", "password", "TestPassword123"))))
                .andExpect(status().isCreated()).andReturn();
        JsonNode registered = mapper.readTree(registration.getResponse().getContentAsString());
        assertThat(registered.required("accessToken").asText()).isNotBlank();
        var membership = mvc.perform(post("/auth/membership-requests").contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(Map.of("tenantSlug", "privilege-test", "email",
                        "member@privilege.test", "password", "TestPassword123"))))
                .andExpect(status().isAccepted()).andReturn();
        String requestId = mapper.readTree(membership.getResponse().getContentAsString()).required("id").asText();
        mvc.perform(post("/tenants/membership-requests/{id}/approve", requestId)
                .header("Authorization", "Bearer " + registered.required("accessToken").asText()))
                .andExpect(status().isNoContent());
        var memberLogin = mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(Map.of("tenantSlug", "privilege-test", "email",
                        "member@privilege.test", "password", "TestPassword123"))))
                .andExpect(status().isOk()).andReturn();
        String memberToken = mapper.readTree(memberLogin.getResponse().getContentAsString()).required("accessToken")
                .asText();
        mvc.perform(get("/tenants/membership-requests").header("Authorization", "Bearer " + memberToken))
                .andExpect(status().isForbidden());
        var login = mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(Map.of("tenantSlug", "privilege-test", "email",
                        "admin@privilege.test", "password", "TestPassword123"))))
                .andExpect(status().isOk()).andReturn();
        String refresh = mapper.readTree(login.getResponse().getContentAsString()).required("refreshToken").asText();
        var rotated = mvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(Map.of("refreshToken", refresh)))).andExpect(status().isOk())
                .andReturn();
        JsonNode tokens = mapper.readTree(rotated.getResponse().getContentAsString());
        assertThat(tokens.required("refreshToken").asText()).isNotEqualTo(refresh);
        mvc.perform(post("/auth/logout").header("Authorization", "Bearer " + tokens.required("accessToken").asText())
                .contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(Map.of("refreshToken", tokens.required("refreshToken").asText()))))
                .andExpect(status().isNoContent());
        mvc.perform(get("/actuator/health/readiness")).andExpect(status().isOk());
    }

    @Test
    void rejectsConcurrentSlugCollisionWithProblemDetails() throws Exception {
        var executor = Executors.newFixedThreadPool(2);
        try (var blocker = connect(MIGRATOR, MIGRATOR_PASSWORD);
                var admin = connect("auth_admin", POSTGRES.getPassword())) {
            blocker.setAutoCommit(false);
            try {
                try (var statement = blocker.createStatement()) {
                    statement.execute("LOCK TABLE tenant IN SHARE MODE");
                }
                var first = executor.submit(() -> provisionConcurrentTenant("first@collision.test"));
                var second = executor.submit(() -> provisionConcurrentTenant("second@collision.test"));
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
                boolean waiting = false;
                while (System.nanoTime() < deadline) {
                    int blocked = Integer.parseInt(scalar(admin,
                            "SELECT count(*)::text FROM pg_stat_activity WHERE datname=current_database() "
                                    + "AND wait_event_type='Lock' AND lower(query) LIKE '%insert%tenant%'"));
                    if (blocked >= 2) {
                        waiting = true;
                        break;
                    }
                    Thread.sleep(50);
                }
                assertThat(waiting).as("both tenant inserts must wait for the concurrent transaction").isTrue();
                blocker.commit();
                var responses = java.util.List.of(first.get(15, TimeUnit.SECONDS).getResponse(),
                        second.get(15, TimeUnit.SECONDS).getResponse());
                assertThat(responses).extracting(response -> response.getStatus()).containsExactlyInAnyOrder(201, 409);
                var conflict = responses.stream().filter(response -> response.getStatus() == 409).findFirst()
                        .orElseThrow();
                assertThat(conflict.getContentType()).startsWith(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
                assertThat(mapper.readTree(conflict.getContentAsString()).required("code").asText())
                        .isEqualTo("resource-conflict");
                var success = responses.stream().filter(response -> response.getStatus() == 201).findFirst()
                        .orElseThrow();
                assertThat(mapper.readTree(success.getContentAsString()).required("tenantSlug").asText())
                        .isEqualTo("concurrent-collision");
                assertThat(scalar(admin, "SELECT count(*)::text FROM tenant WHERE slug='concurrent-collision'"))
                        .isEqualTo("1");
                assertThat(scalar(admin,
                        "SELECT count(*)::text FROM users WHERE email IN ('first@collision.test','second@collision.test')"))
                        .isEqualTo("1");
                assertThat(scalar(admin, "SELECT count(*)::text FROM refresh_token r JOIN users u ON r.user_id=u.id "
                        + "WHERE u.email IN ('first@collision.test','second@collision.test')")).isEqualTo("1");
                assertThatThrownBy(() -> {
                    try (var runtime = dataSource.getConnection();
                            var insert = runtime.prepareStatement(
                                    "INSERT INTO tenant(id, name, domain, slug) VALUES (?, ?, ?, ?)")) {
                        insert.setObject(1, UUID.randomUUID());
                        insert.setString(2, "Another tenant");
                        insert.setString(3, "other.test");
                        insert.setString(4, "concurrent-collision");
                        insert.executeUpdate();
                    }
                }).isInstanceOfSatisfying(SQLException.class, ex -> assertThat(ex.getSQLState()).isEqualTo("23505"));
            } finally {
                blocker.rollback();
            }
        } finally {
            executor.shutdownNow();
        }
    }

    private org.springframework.test.web.servlet.MvcResult provisionConcurrentTenant(String email) throws Exception {
        return mvc.perform(post("/admin/tenants")
                .header("X-Admin-Token", TestSecurityProperties.PLATFORM_ADMIN_TOKEN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(mapper
                        .writeValueAsString(Map.of("tenantName", "Concurrent Collision", "slug", "concurrent-collision",
                                "email", email, "password", "TestPassword123"))))
                .andReturn();
    }

}
