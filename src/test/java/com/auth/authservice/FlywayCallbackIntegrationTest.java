package com.auth.authservice;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Testcontainers
class FlywayCallbackIntegrationTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    @TempDir Path migrations;

    @Test void transactionalMigrationAndRestart() throws Exception { verify("callback_tx_ok", true, false); }
    @Test void nonTransactionalMigrationAndRestart() throws Exception { verify("callback_nontx_ok", false, false); }
    @Test void transactionalFailureAndRetry() throws Exception { verify("callback_tx_fail", true, true); }
    @Test void nonTransactionalFailureAndRetry() throws Exception { verify("callback_nontx_fail", false, true); }

    private void verify(String database, boolean transactional, boolean fail) throws Exception {
        try (var admin = DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = admin.createStatement()) {
            statement.execute("CREATE DATABASE " + database);
        }
        String url = POSTGRES.getJdbcUrl().replace("/" + POSTGRES.getDatabaseName(), "/" + database);
        try (var connection = DriverManager.getConnection(url, POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.createStatement()) {
            statement.execute("CREATE SCHEMA auth_flyway");
        }
        Files.copy(Path.of("src/main/resources/db/migration/beforeEachMigrate.sql"), migrations.resolve("beforeEachMigrate.sql"));
        String sql = "CREATE TABLE callback_probe AS SELECT current_schema() AS schema_name;\n";
        if (!transactional) sql += "CREATE INDEX CONCURRENTLY callback_probe_idx ON callback_probe(schema_name);\n";
        if (fail) sql += "SELECT 1/0;\n";
        Path migration = migrations.resolve("V1__callback_probe.sql");
        Files.writeString(migration, sql);
        if (!transactional) Files.writeString(migrations.resolve("V1__callback_probe.sql.conf"), "executeInTransaction=false\n");
        Flyway flyway = Flyway.configure().dataSource(url, POSTGRES.getUsername(), POSTGRES.getPassword())
                .defaultSchema("auth_flyway").schemas("auth_flyway").createSchemas(false)
                .configuration(java.util.Map.of("flyway.postgresql.transactional.lock", "false"))
                .locations("filesystem:" + migrations.toAbsolutePath()).load();
        if (fail) {
            assertThatThrownBy(flyway::migrate).isInstanceOf(FlywayException.class);
        } else {
            assertThat(flyway.migrate().migrationsExecuted).isEqualTo(1);
            assertThat(flyway.migrate().migrationsExecuted).isZero();
        }
        try (var connection = DriverManager.getConnection(url, POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.createStatement()) {
            try (var rows = statement.executeQuery("SELECT to_regclass('public.callback_probe') IS NOT NULL, to_regclass('auth_flyway.callback_probe') IS NOT NULL")) {
                rows.next();
                assertThat(rows.getBoolean(1)).isEqualTo(!fail || !transactional);
                assertThat(rows.getBoolean(2)).isFalse();
            }
            if (!fail || !transactional) {
                try (var rows = statement.executeQuery("SELECT schema_name FROM public.callback_probe")) {
                    rows.next(); assertThat(rows.getString(1)).isEqualTo("public");
                }
            }
            try (var rows = statement.executeQuery("SELECT count(*) FROM auth_flyway.flyway_schema_history WHERE version='1' AND success=" + (!fail))) {
                rows.next();
                assertThat(rows.getInt(1)).isEqualTo(fail && transactional ? 0 : 1);
            }
        }
        if (fail) assertThatThrownBy(flyway::migrate).isInstanceOf(FlywayException.class);
    }
}
