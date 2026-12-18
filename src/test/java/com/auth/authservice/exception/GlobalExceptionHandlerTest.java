package com.auth.authservice.exception;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.sql.SQLException;
import java.util.UUID;

import org.hibernate.exception.ConstraintViolationException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import com.auth.authservice.service.RefreshTokenValidationException;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;

class GlobalExceptionHandlerTest {

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new ExceptionController())
                .setControllerAdvice(new GlobalExceptionHandler(new ProblemDetailFactory()))
                .build();
    }

    @Test
    void returnsRfc9457ValidationErrorsWithFieldErrors() throws Exception {
        mockMvc.perform(post("/test/validation")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.type").value("/problems/validation-error"))
                .andExpect(jsonPath("$.title").value("Validation failed"))
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.detail").value("One or more fields are invalid."))
                .andExpect(jsonPath("$.instance").value("/test/validation"))
                .andExpect(jsonPath("$.code").value("validation-error"))
                .andExpect(jsonPath("$.fieldErrors.email").value("must not be blank"));
    }

    @Test
    void returnsInvalidRequestForMalformedJsonWithoutFieldErrors() throws Exception {
        mockMvc.perform(post("/test/validation")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("invalid-request"))
                .andExpect(jsonPath("$.fieldErrors").doesNotExist());
    }

    @Test
    void returnsInvalidRequestForIncompatibleParameters() throws Exception {
        mockMvc.perform(get("/test/type/not-a-uuid"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("invalid-request"))
                .andExpect(jsonPath("$.detail").value("A request parameter has an invalid value."));
    }

    @Test
    void returnsGenericCredentialsResponse() throws Exception {
        mockMvc.perform(get("/test/credentials"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("invalid-credentials"))
                .andExpect(jsonPath("$.detail").value("The supplied credentials are invalid."))
                .andExpect(jsonPath("$.detail")
                        .value(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("email"))));
    }

    @Test
    void returnsGenericRefreshTokenResponse() throws Exception {
        mockMvc.perform(get("/test/refresh"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("invalid-refresh-token"))
                .andExpect(jsonPath("$.detail").value("The refresh token is invalid."));
    }

    @Test
    void mapsAuthorizationAndDomainErrorsWithoutExceptionMessages() throws Exception {
        mockMvc.perform(get("/test/access-denied"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("access-denied"));
        mockMvc.perform(get("/test/domain-not-allowed"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("domain-not-allowed"));
    }

    @Test
    void mapsMembershipNotFoundWithoutTenantDetails() throws Exception {
        mockMvc.perform(get("/test/membership-not-found"))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("membership-request-not-found"))
                .andExpect(jsonPath("$.detail").value("The membership request was not found."));
    }

    @Test
    void mapsKnownDomainConflictsToStableCodes() throws Exception {
        mockMvc.perform(get("/test/email-conflict"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("email-already-registered"));
        mockMvc.perform(get("/test/membership-conflict"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("membership-request-already-exists"));
    }

    @Test
    void mapsOnlyRecognizedUniqueConstraintsToConflict() throws Exception {
        mockMvc.perform(get("/test/known-unique-conflict"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("resource-conflict"));
        mockMvc.perform(get("/test/unknown-integrity-error"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value("internal-error"));
    }

    @Test
    void mapsRedisBlacklistWriteFailureWithoutInfrastructureDetails() throws Exception {
        mockMvc.perform(get("/test/redis-blacklist-unavailable"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("authentication-service-unavailable"));
    }

    @Test
    void returnsSafeInternalErrors() throws Exception {
        mockMvc.perform(get("/test/internal"))
                .andExpect(status().isInternalServerError())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("internal-error"))
                .andExpect(jsonPath("$.detail").value("An unexpected error occurred."))
                .andExpect(jsonPath("$.detail")
                        .value(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("database-password"))));
    }

    @Test
    void preservesNativeHttpStatusWithoutLeakingNativeReason() throws Exception {
        mockMvc.perform(get("/test/native"))
                .andExpect(status().isTooManyRequests())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("http-error"))
                .andExpect(jsonPath("$.detail").value("The HTTP request could not be processed."));
    }

    @RestController
    @RequestMapping("/test")
    static class ExceptionController {

        @PostMapping("/validation")
        void validate(@Valid @RequestBody ValidationRequest request) {
        }

        @GetMapping("/type/{id}")
        void typeMismatch(@PathVariable UUID id) {
        }

        @GetMapping("/credentials")
        void invalidCredentials() {
            throw new InvalidCredentialsException();
        }

        @GetMapping("/refresh")
        void invalidRefreshToken() {
            throw new RefreshTokenValidationException("Refresh token was reused: secret-token");
        }

        @GetMapping("/access-denied")
        void accessDenied() {
            throw new AccessDeniedException("Missing role ADMIN");
        }

        @GetMapping("/domain-not-allowed")
        void domainNotAllowed() {
            throw new DomainNotAllowedException();
        }

        @GetMapping("/membership-not-found")
        void membershipNotFound() {
            throw new MembershipRequestNotFoundException();
        }

        @GetMapping("/email-conflict")
        void emailConflict() {
            throw new EmailAlreadyRegisteredException();
        }

        @GetMapping("/membership-conflict")
        void membershipConflict() {
            throw new MembershipRequestAlreadyExistsException();
        }

        @GetMapping("/redis-blacklist-unavailable")
        void redisBlacklistUnavailable() {
            throw new RedisBlacklistUnavailableException();
        }

        @GetMapping("/known-unique-conflict")
        void knownUniqueConflict() {
            throw integrityViolation("uk_users_email_tenant");
        }

        @GetMapping("/unknown-integrity-error")
        void unknownIntegrityError() {
            throw integrityViolation("fk_users_tenant");
        }

        @GetMapping("/internal")
        void internal() {
            throw new IllegalStateException("database-password=not-for-clients");
        }

        @GetMapping("/native")
        void nativeError() {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "internal rate limit state");
        }

        private DataIntegrityViolationException integrityViolation(String constraintName) {
            ConstraintViolationException constraintViolation = new ConstraintViolationException(
                    "database details", new SQLException("duplicate key"), constraintName);
            return new DataIntegrityViolationException("database details", constraintViolation);
        }
    }

    record ValidationRequest(@NotBlank String email) {
    }
}
