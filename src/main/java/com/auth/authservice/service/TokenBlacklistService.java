package com.auth.authservice.service;

import java.time.Duration;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

@Service
public class TokenBlacklistService {
    private static final String KEY_PREFIX = "token-blacklist:";
    private final StringRedisTemplate redisTemplate;

    public TokenBlacklistService(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public void blacklistToken(String token, long expirationMillis) {
        if (token == null || token.isBlank() || expirationMillis <= 0) {
            return;
        }
        Duration duration = Duration.ofMillis(expirationMillis);

        redisTemplate.opsForValue().set(
                redisKey(token),
                "blacklisted",
                duration);
    }

    public boolean isBlacklisted(String token) {
        if (token == null || token.isBlank()) {
            return false;
        }

        Boolean hashedKeyExists = redisTemplate.hasKey(redisKey(token));
        if (Boolean.TRUE.equals(hashedKeyExists)) {
            return true;
        }

        // Legacy entries expire with the access-token TTL. Read them only to prevent a
        // revoked token created before the key-format migration from becoming valid again.
        Boolean legacyKeyExists = redisTemplate.hasKey(token);
        return Boolean.TRUE.equals(legacyKeyExists);
    }

    private String redisKey(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8));
            return KEY_PREFIX + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }
}
