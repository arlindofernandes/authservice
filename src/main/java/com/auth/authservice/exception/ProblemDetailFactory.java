package com.auth.authservice.exception;

import java.net.URI;
import java.util.Map;
import java.util.regex.Pattern;

import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.stereotype.Component;

@Component
public class ProblemDetailFactory {

    private static final Pattern ERROR_CODE_PATTERN = Pattern.compile("[a-z0-9]+(?:-[a-z0-9]+)*");

    public ProblemDetail create(
            HttpStatusCode status,
            String code,
            String title,
            String detail,
            URI instance
    ) {
        return create(status, code, title, detail, instance, Map.of());
    }

    public ProblemDetail create(
            HttpStatusCode status,
            String code,
            String title,
            String detail,
            URI instance,
            Map<String, String> fieldErrors
    ) {
        validateCode(code);

        ProblemDetail problemDetail = ProblemDetail.forStatusAndDetail(status, detail);
        problemDetail.setType(URI.create("/problems/" + code));
        problemDetail.setTitle(title);
        problemDetail.setInstance(instance);
        problemDetail.setProperty("code", code);

        if (fieldErrors != null && !fieldErrors.isEmpty()) {
            problemDetail.setProperty("fieldErrors", Map.copyOf(fieldErrors));
        }

        return problemDetail;
    }

    private void validateCode(String code) {
        if (code == null || !ERROR_CODE_PATTERN.matcher(code).matches()) {
            throw new IllegalArgumentException("Error code must use kebab-case");
        }
    }
}
