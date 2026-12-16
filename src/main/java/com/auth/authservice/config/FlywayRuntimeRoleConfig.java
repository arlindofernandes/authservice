package com.auth.authservice.config;

import java.util.HashMap;
import java.util.regex.Pattern;
import org.springframework.boot.flyway.autoconfigure.FlywayConfigurationCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

@Configuration(proxyBeanMethods = false)
public class FlywayRuntimeRoleConfig {
    private static final Pattern ROLE_NAME = Pattern.compile("[a-z_][a-z0-9_]{0,62}");

    @Bean
    FlywayConfigurationCustomizer runtimeRolePlaceholder(Environment environment) {
        return configuration -> {
            String role = environment.getProperty("spring.datasource.username");
            if (role == null || !ROLE_NAME.matcher(role).matches()) {
                throw new IllegalStateException("Datasource username must be a lowercase PostgreSQL role identifier");
            }
            var placeholders = new HashMap<>(configuration.getPlaceholders());
            placeholders.put("auth_runtime_role", role);
            configuration.placeholders(placeholders);
        };
    }
}
