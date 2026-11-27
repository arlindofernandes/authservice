package com.auth.authservice.exception;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;

class ProblemDetailFactoryTest {

    private final ProblemDetailFactory factory = new ProblemDetailFactory();

    @Test
    void createsProblemDetailWithStableCodeAndInstance() {
        ProblemDetail problemDetail = factory.create(
                HttpStatus.CONFLICT,
                "email-already-registered",
                "Email already registered",
                "The email is already registered for this tenant",
                URI.create("/auth/membership-requests")
        );

        assertThat(problemDetail.getType()).isEqualTo(URI.create("/problems/email-already-registered"));
        assertThat(problemDetail.getTitle()).isEqualTo("Email already registered");
        assertThat(problemDetail.getStatus()).isEqualTo(HttpStatus.CONFLICT.value());
        assertThat(problemDetail.getDetail()).isEqualTo("The email is already registered for this tenant");
        assertThat(problemDetail.getInstance()).isEqualTo(URI.create("/auth/membership-requests"));
        assertThat(problemDetail.getProperties()).containsEntry("code", "email-already-registered");
    }

    @Test
    void addsFieldErrorsOnlyWhenProvided() {
        ProblemDetail problemDetail = factory.create(
                HttpStatus.BAD_REQUEST,
                "validation-error",
                "Validation failed",
                "One or more fields are invalid",
                URI.create("/auth/login"),
                Map.of("email", "must be a well-formed email address")
        );

        assertThat(problemDetail.getProperties())
                .containsEntry("code", "validation-error")
                .containsEntry("fieldErrors", Map.of("email", "must be a well-formed email address"));
    }

    @Test
    void rejectsCodesOutsideKebabCase() {
        assertThatThrownBy(() -> factory.create(
                HttpStatus.BAD_REQUEST,
                "ValidationError",
                "Validation failed",
                "One or more fields are invalid",
                URI.create("/auth/login")
        )).isInstanceOf(IllegalArgumentException.class);
    }
}
