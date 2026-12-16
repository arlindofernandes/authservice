package com.auth.authservice.config;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FlywayRuntimeRoleConfigTest {
    @Test
    void acceptsOnlySafeIdentifiersForTheMigrationPlaceholder() {
        var configuration = Flyway.configure();
        var customizer = new FlywayRuntimeRoleConfig().runtimeRolePlaceholder(
                new MockEnvironment().withProperty("spring.datasource.username", "runtime_42"));
        customizer.customize(configuration);
        assertThat(configuration.getPlaceholders()).containsEntry("auth_runtime_role", "runtime_42");
        var unsafe = new FlywayRuntimeRoleConfig().runtimeRolePlaceholder(
                new MockEnvironment().withProperty("spring.datasource.username", "runtime\";DROP TABLE users;--"));
        assertThatThrownBy(() -> unsafe.customize(Flyway.configure())).isInstanceOf(IllegalStateException.class);
    }
}
