package com.auth.authservice.security;

import java.net.URI;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import com.auth.authservice.exception.ProblemDetailFactory;
import com.auth.authservice.exception.ProblemDetailResponseWriter;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class ProblemDetailAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final ProblemDetailFactory problemDetailFactory;
    private final ProblemDetailResponseWriter problemDetailResponseWriter;

    public ProblemDetailAuthenticationEntryPoint(
            ProblemDetailFactory problemDetailFactory,
            ProblemDetailResponseWriter problemDetailResponseWriter) {
        this.problemDetailFactory = problemDetailFactory;
        this.problemDetailResponseWriter = problemDetailResponseWriter;
    }

    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException authenticationException) throws java.io.IOException {
        if (response.isCommitted()) {
            return;
        }

        if (response.getHeader(HttpHeaders.WWW_AUTHENTICATE) == null) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        }

        ProblemDetail problemDetail = problemDetailFactory.create(
                HttpStatus.UNAUTHORIZED,
                "unauthorized",
                "Unauthorized",
                "Authentication is required.",
                URI.create(request.getRequestURI()));
        problemDetailResponseWriter.write(response, problemDetail);
    }
}
