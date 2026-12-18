package com.auth.authservice.support;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

import org.springframework.test.context.DynamicPropertyRegistry;

public final class TestSecurityProperties {
    public static final String PLATFORM_ADMIN_TOKEN = "platform-admin-test-token";

    private static final KeyPair KEY_PAIR = generateKeyPair();
    private static final String PRIVATE_KEY = Base64.getEncoder().encodeToString(KEY_PAIR.getPrivate().getEncoded());
    private static final String PUBLIC_KEY = Base64.getEncoder().encodeToString(KEY_PAIR.getPublic().getEncoded());

    private TestSecurityProperties() {
    }

    public static void register(DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.username", () -> "auth_app");
        registry.add("spring.data.redis.password", () -> TestRedisContainer.RUNTIME_PASSWORD);
        registry.add("jwt.private-key", () -> PRIVATE_KEY);
        registry.add("jwt.public-key", () -> PUBLIC_KEY);
        registry.add("jwt.issuer", () -> "auth-service-test");
        registry.add("jwt.audience", () -> "auth-service-test-clients");
        registry.add("jwt.key-id", () -> "auth-service-test-key");
        registry.add("jwt.expiration", () -> 900_000L);
        registry.add("admin.registration.token", () -> PLATFORM_ADMIN_TOKEN);
    }

    public static String privateKey() {
        return PRIVATE_KEY;
    }

    public static String publicKey() {
        return PUBLIC_KEY;
    }

    private static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (java.security.GeneralSecurityException exception) {
            throw new IllegalStateException("Unable to generate test RSA key pair", exception);
        }
    }
}
