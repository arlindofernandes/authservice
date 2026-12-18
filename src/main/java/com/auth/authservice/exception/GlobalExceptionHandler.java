package com.auth.authservice.exception;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.hibernate.exception.ConstraintViolationException;
import org.springframework.beans.TypeMismatchException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.FieldError;
import org.springframework.web.ErrorResponseException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.ServletWebRequest;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

import com.auth.authservice.service.RefreshTokenValidationException;

import jakarta.servlet.http.HttpServletRequest;

@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Set<String> KNOWN_UNIQUE_CONSTRAINTS = Set.of(
            "uk_users_email_tenant",
            "uk_tenant_slug",
            "uk_membership_request_email_tenant",
            "permission_name_key",
            "role_name_key",
            "idx_refresh_token_token");

    private final ProblemDetailFactory problemDetailFactory;

    public GlobalExceptionHandler(ProblemDetailFactory problemDetailFactory) {
        this.problemDetailFactory = problemDetailFactory;
    }

    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(
            MethodArgumentNotValidException exception,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request) {
        Map<String, String> fieldErrors = new LinkedHashMap<>();
        exception.getBindingResult().getAllErrors().forEach(error -> {
            String field = error instanceof FieldError fieldError ? fieldError.getField() : error.getObjectName();
            fieldErrors.putIfAbsent(field, error.getDefaultMessage());
        });
        return mvcProblem(status, "validation-error", "Validation failed",
                "One or more fields are invalid.", request, fieldErrors, headers);
    }

    @Override
    protected ResponseEntity<Object> handleHttpMessageNotReadable(
            HttpMessageNotReadableException exception,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request) {
        return mvcProblem(status, "invalid-request", "Invalid request",
                "The request body is malformed or unreadable.", request, Map.of(), headers);
    }

    @Override
    protected ResponseEntity<Object> handleTypeMismatch(
            TypeMismatchException exception,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request) {
        return mvcProblem(status, "invalid-request", "Invalid request",
                "A request parameter has an invalid value.", request, Map.of(), headers);
    }

    @Override
    protected ResponseEntity<Object> handleMissingServletRequestParameter(
            MissingServletRequestParameterException exception,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request) {
        return mvcProblem(status, "invalid-request", "Invalid request",
                "A required request parameter is missing.", request, Map.of(), headers);
    }

    @Override
    protected ResponseEntity<Object> handleErrorResponseException(
            ErrorResponseException exception,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request) {
        String detail = status.is4xxClientError()
                ? "The HTTP request could not be processed."
                : "An unexpected error occurred.";
        return mvcProblem(status, "http-error", "HTTP request error", detail, request, Map.of(), headers);
    }

    @ExceptionHandler(jakarta.validation.ConstraintViolationException.class)
    public ResponseEntity<ProblemDetail> handleConstraintViolation(
            jakarta.validation.ConstraintViolationException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.BAD_REQUEST, "validation-error", "Validation failed",
                "One or more fields are invalid.", request, Map.of());
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ProblemDetail> handleInvalidCredentials(
            InvalidCredentialsException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.UNAUTHORIZED, "invalid-credentials", "Invalid credentials",
                "The supplied credentials are invalid.", request, Map.of());
    }

    @ExceptionHandler({ RefreshTokenValidationException.class })
    public ResponseEntity<ProblemDetail> handleInvalidRefreshToken(
            RefreshTokenValidationException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.UNAUTHORIZED, "invalid-refresh-token", "Invalid refresh token",
                "The refresh token is invalid.", request, Map.of());
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ProblemDetail> handleAuthenticationException(
            AuthenticationException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.UNAUTHORIZED, "invalid-credentials", "Invalid credentials",
                "The supplied credentials are invalid.", request, Map.of());
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ProblemDetail> handleAccessDenied(
            AccessDeniedException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.FORBIDDEN, "access-denied", "Access denied",
                "You do not have permission to perform this action.", request, Map.of());
    }

    @ExceptionHandler(DomainNotAllowedException.class)
    public ResponseEntity<ProblemDetail> handleDomainNotAllowed(
            DomainNotAllowedException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.FORBIDDEN, "domain-not-allowed", "Domain not allowed",
                "The email domain is not allowed for this tenant.", request, Map.of());
    }

    @ExceptionHandler(MembershipRequestNotFoundException.class)
    public ResponseEntity<ProblemDetail> handleMembershipRequestNotFound(
            MembershipRequestNotFoundException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.NOT_FOUND, "membership-request-not-found", "Membership request not found",
                "The membership request was not found.", request, Map.of());
    }

    @ExceptionHandler(EmailAlreadyRegisteredException.class)
    public ResponseEntity<ProblemDetail> handleEmailAlreadyRegistered(
            EmailAlreadyRegisteredException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.CONFLICT, "email-already-registered", "Email already registered",
                "The email is already registered for this tenant.", request, Map.of());
    }

    @ExceptionHandler(MembershipRequestAlreadyExistsException.class)
    public ResponseEntity<ProblemDetail> handleMembershipRequestAlreadyExists(
            MembershipRequestAlreadyExistsException exception,
            HttpServletRequest request) {
        return problem(HttpStatus.CONFLICT, "membership-request-already-exists", "Membership request already exists",
                "A membership request already exists for this email in this tenant.", request, Map.of());
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<ProblemDetail> handleDataIntegrityViolation(
            DataIntegrityViolationException exception,
            HttpServletRequest request) {
        if (hasKnownUniqueConstraint(exception)) {
            return problem(HttpStatus.CONFLICT, "resource-conflict", "Resource conflict",
                    "A resource with these values already exists.", request, Map.of());
        }
        return internalError(request);
    }

    @ExceptionHandler(RedisBlacklistUnavailableException.class)
    public ResponseEntity<ProblemDetail> handleRedisBlacklistUnavailable(
            RedisBlacklistUnavailableException exception, HttpServletRequest request) {
        return problem(HttpStatus.SERVICE_UNAVAILABLE, "authentication-service-unavailable",
                "Authentication service unavailable", "Authentication service is temporarily unavailable.",
                request, Map.of());
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetail> handleUnexpectedException(Exception exception, HttpServletRequest request) {
        return internalError(request);
    }

    private ResponseEntity<ProblemDetail> internalError(HttpServletRequest request) {
        return problem(HttpStatus.INTERNAL_SERVER_ERROR, "internal-error", "Internal server error",
                "An unexpected error occurred.", request, Map.of());
    }

    private ResponseEntity<ProblemDetail> problem(
            HttpStatusCode status,
            String code,
            String title,
            String detail,
            HttpServletRequest request,
            Map<String, String> fieldErrors) {
        return ResponseEntity.status(status)
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problemDetailFactory.create(status, code, title, detail,
                        URI.create(request.getRequestURI()), fieldErrors));
    }

    private ResponseEntity<Object> mvcProblem(
            HttpStatusCode status,
            String code,
            String title,
            String detail,
            WebRequest request,
            Map<String, String> fieldErrors,
            HttpHeaders headers) {
        HttpHeaders responseHeaders = new HttpHeaders();
        responseHeaders.putAll(headers);
        responseHeaders.setContentType(MediaType.APPLICATION_PROBLEM_JSON);
        ProblemDetail body = problemDetailFactory.create(status, code, title, detail, instance(request), fieldErrors);
        return new ResponseEntity<>(body, responseHeaders, status);
    }

    private URI instance(WebRequest request) {
        if (request instanceof ServletWebRequest servletWebRequest) {
            return URI.create(servletWebRequest.getRequest().getRequestURI());
        }
        return URI.create("/");
    }

    private boolean hasKnownUniqueConstraint(DataIntegrityViolationException exception) {
        Throwable cause = exception;
        while (cause != null) {
            if (cause instanceof ConstraintViolationException constraintViolation
                    && KNOWN_UNIQUE_CONSTRAINTS.contains(constraintViolation.getConstraintName())) {
                return true;
            }
            cause = cause.getCause();
        }
        return false;
    }
}
