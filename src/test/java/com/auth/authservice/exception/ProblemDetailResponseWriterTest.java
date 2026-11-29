package com.auth.authservice.exception;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.json.JsonTest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.auth.authservice.support.TestSecurityProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@JsonTest
@ActiveProfiles("test")
class ProblemDetailResponseWriterTest {

    @DynamicPropertySource
    static void securityProperties(DynamicPropertyRegistry registry) {
        TestSecurityProperties.register(registry);
    }

    private final ProblemDetailFactory factory = new ProblemDetailFactory();

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void writesProblemJsonWithExtensionPropertiesAndPreservesExistingHeaders() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setHeader("Retry-After", "60");
        ProblemDetailResponseWriter writer = new ProblemDetailResponseWriter(objectMapper);

        boolean written = writer.write(response, factory.create(
                HttpStatus.BAD_REQUEST,
                "validation-error",
                "Validation failed",
                "One or more fields are invalid",
                URI.create("/auth/login"),
                Map.of("email", "must be a well-formed email address")
        ));

        JsonNode body = objectMapper.readTree(response.getContentAsByteArray());
        assertThat(written).isTrue();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
        assertThat(MediaType.APPLICATION_PROBLEM_JSON.isCompatibleWith(
                MediaType.parseMediaType(response.getContentType())
        )).isTrue();
        assertThat(response.getCharacterEncoding()).isEqualTo("UTF-8");
        assertThat(response.getHeader("Retry-After")).isEqualTo("60");
        assertThat(body.path("type").asText()).isEqualTo("/problems/validation-error");
        assertThat(body.path("title").asText()).isEqualTo("Validation failed");
        assertThat(body.path("status").asInt()).isEqualTo(HttpStatus.BAD_REQUEST.value());
        assertThat(body.path("detail").asText()).isEqualTo("One or more fields are invalid");
        assertThat(body.path("instance").asText()).isEqualTo("/auth/login");
        assertThat(body.path("code").asText()).isEqualTo("validation-error");
        assertThat(body.path("fieldErrors").path("email").asText())
                .isEqualTo("must be a well-formed email address");
    }

    @Test
    void doesNotWriteWhenResponseIsAlreadyCommitted() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setCommitted(true);
        ProblemDetailResponseWriter writer = new ProblemDetailResponseWriter(objectMapper);

        boolean written = writer.write(response, factory.create(
                HttpStatus.UNAUTHORIZED,
                "unauthorized",
                "Unauthorized",
                "Authentication is required",
                URI.create("/api/user")
        ));

        assertThat(written).isFalse();
        assertThat(response.getContentAsByteArray()).isEmpty();
    }
}
