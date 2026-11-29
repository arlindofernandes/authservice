package com.auth.authservice.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

class TokenBlacklistServiceTest {
    private static final String TOKEN = "eyJhbGciOiJSUzI1NiJ9.payload.signature";

    private StringRedisTemplate redisTemplate;
    private ValueOperations<String, String> valueOperations;
    private TokenBlacklistService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redisTemplate = mock(StringRedisTemplate.class);
        valueOperations = mock(ValueOperations.class);
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        service = new TokenBlacklistService(redisTemplate);
    }

    @Test
    void storesOnlyANamespacedSha256DigestAsRedisKey() {
        service.blacklistToken(TOKEN, 60_000);

        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        verify(valueOperations).set(key.capture(), org.mockito.ArgumentMatchers.eq("blacklisted"),
                org.mockito.ArgumentMatchers.eq(Duration.ofMinutes(1)));
        assertThat(key.getValue())
                .startsWith("token-blacklist:")
                .doesNotContain(TOKEN)
                .hasSize("token-blacklist:".length() + 64);
    }

    @Test
    void looksUpTheSameDerivedRedisKey() {
        when(redisTemplate.hasKey(org.mockito.ArgumentMatchers.startsWith("token-blacklist:"))).thenReturn(true);

        assertThat(service.isBlacklisted(TOKEN)).isTrue();

        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        verify(redisTemplate).hasKey(key.capture());
        assertThat(key.getValue()).startsWith("token-blacklist:").doesNotContain(TOKEN);
    }

    @Test
    void recognizesLegacyRawTokenKeysOnlyDuringTheReadTransition() {
        when(redisTemplate.hasKey(org.mockito.ArgumentMatchers.startsWith("token-blacklist:"))).thenReturn(false);
        when(redisTemplate.hasKey(TOKEN)).thenReturn(true);

        assertThat(service.isBlacklisted(TOKEN)).isTrue();

        verify(redisTemplate).hasKey(org.mockito.ArgumentMatchers.startsWith("token-blacklist:"));
        verify(redisTemplate).hasKey(TOKEN);
    }

    @Test
    void doesNotReadTheLegacyKeyWhenTheHashedKeyExists() {
        when(redisTemplate.hasKey(org.mockito.ArgumentMatchers.startsWith("token-blacklist:"))).thenReturn(true);

        assertThat(service.isBlacklisted(TOKEN)).isTrue();

        verify(redisTemplate).hasKey(org.mockito.ArgumentMatchers.startsWith("token-blacklist:"));
        verifyNoMoreInteractions(redisTemplate);
    }

    @Test
    void ignoresBlankTokensAndNonPositiveExpiration() {
        service.blacklistToken("", 60_000);
        service.blacklistToken(TOKEN, 0);

        verify(valueOperations, never()).set(org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any(Duration.class));
        assertThat(service.isBlacklisted(" ")).isFalse();
        verify(redisTemplate, never()).hasKey(org.mockito.ArgumentMatchers.anyString());
    }
}
