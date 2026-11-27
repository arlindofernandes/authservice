package com.auth.authservice.security;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.jspecify.annotations.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.auth.authservice.config.AdminRegistrationProperties;
import com.auth.authservice.exception.ProblemDetailFactory;
import com.auth.authservice.exception.ProblemDetailResponseWriter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class PlatformAdminAuthenticationFilter extends OncePerRequestFilter {
    static final String ADMIN_TOKEN_HEADER = "X-Admin-Token";
    private final AdminRegistrationProperties properties;
    private final ProblemDetailFactory problemDetailFactory;
    private final ProblemDetailResponseWriter problemDetailResponseWriter;

    public PlatformAdminAuthenticationFilter(
            AdminRegistrationProperties properties,
            ProblemDetailFactory problemDetailFactory,
            ProblemDetailResponseWriter problemDetailResponseWriter) {
        this.properties = properties;
        this.problemDetailFactory = problemDetailFactory;
        this.problemDetailResponseWriter = problemDetailResponseWriter;
    }

    @Override
    protected boolean shouldNotFilter(@NonNull HttpServletRequest request) {
        return !PlatformAdminRequestMatchers.TENANT_CREATION.matches(request)
                && !PlatformAdminRequestMatchers.PROMETHEUS.matches(request);
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request, @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {
        String suppliedToken = request.getHeader(ADMIN_TOKEN_HEADER);
        if (suppliedToken == null || !MessageDigest.isEqual(
                properties.getToken().getBytes(StandardCharsets.UTF_8),
                suppliedToken.getBytes(StandardCharsets.UTF_8))) {
            writeInvalidPlatformAdminToken(request, response);
            return;
        }

        var authentication = new UsernamePasswordAuthenticationToken(
                "platform-admin", null, List.of(new SimpleGrantedAuthority("ROLE_PLATFORM_ADMIN")));
        SecurityContextHolder.getContext().setAuthentication(authentication);
        filterChain.doFilter(request, response);
    }

    private void writeInvalidPlatformAdminToken(
            HttpServletRequest request,
            HttpServletResponse response) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        if (response.getHeader(HttpHeaders.WWW_AUTHENTICATE) == null) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "AdminToken");
        }
        ProblemDetail problemDetail = problemDetailFactory.create(
                HttpStatus.UNAUTHORIZED,
                "invalid-platform-admin-token",
                "Invalid platform administrator token",
                "Platform administrator authentication is required.",
                URI.create(request.getRequestURI()));
        problemDetailResponseWriter.write(response, problemDetail);
    }
}
