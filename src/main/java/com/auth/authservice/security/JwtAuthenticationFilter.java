package com.auth.authservice.security;

import java.io.IOException;
import java.net.URI;
import java.util.UUID;

import org.jspecify.annotations.NonNull;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.dao.TransientDataAccessResourceException;
import org.springframework.data.redis.RedisSystemException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.auth.authservice.entity.User;
import com.auth.authservice.exception.ProblemDetailFactory;
import com.auth.authservice.exception.ProblemDetailResponseWriter;
import com.auth.authservice.repository.UserRepository;
import com.auth.authservice.service.JwtService;
import com.auth.authservice.service.TokenBlacklistService;
import com.auth.authservice.service.ValidatedAccessToken;

import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final UserDetailsService userDetailsService;
    private final UserRepository userRepository;
    private final TokenBlacklistService tokenBlacklistService;
    private final ProblemDetailFactory problemDetailFactory;
    private final ProblemDetailResponseWriter problemDetailResponseWriter;

    public JwtAuthenticationFilter(
            JwtService jwtService,
            UserDetailsService userDetailsService,
            UserRepository userRepository,
            TokenBlacklistService tokenBlacklistService,
            ProblemDetailFactory problemDetailFactory,
            ProblemDetailResponseWriter problemDetailResponseWriter) {
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
        this.userRepository = userRepository;
        this.tokenBlacklistService = tokenBlacklistService;
        this.problemDetailFactory = problemDetailFactory;
        this.problemDetailResponseWriter = problemDetailResponseWriter;
    }

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {

        try {
            final String authHeader = request.getHeader("Authorization");

            if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                filterChain.doFilter(request, response);
                return;
            }

            final String jwt = authHeader.substring(7);

            final ValidatedAccessToken validatedToken;

            try {
                validatedToken = jwtService.validateAccessToken(jwt);
            } catch (JwtException | IllegalArgumentException e) {
                writeInvalidToken(response, request);
                return;
            }

            try {
                if (tokenBlacklistService.isBlacklisted(jwt)) {
                    writeInvalidToken(response, request);
                    return;
                }
            } catch (DataAccessResourceFailureException | TransientDataAccessResourceException
                    | QueryTimeoutException | RedisSystemException e) {
                writeAuthenticationServiceUnavailable(response, request);
                return;
            }

            String email = validatedToken.email();
            UUID tenantId = validatedToken.tenantId();
            UUID userId = validatedToken.userId();
            TenantContext.set(tenantId);

            try {
                User user = userRepository.findByEmailAndTenantId(email, tenantId)
                        .orElseThrow(() -> new UsernameNotFoundException("User not found"));
                if (!userId.equals(user.getId())) {
                    throw new IllegalArgumentException("JWT userId does not match the authenticated user");
                }

                if (SecurityContextHolder.getContext().getAuthentication() == null) {
                    UserDetails userDetails = userDetailsService.loadUserByUsername(email);

                    if (jwtService.isTokenValid(validatedToken, userDetails, tenantId)) {
                        UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                                userDetails,
                                null,
                                userDetails.getAuthorities());

                        authToken.setDetails(
                                new WebAuthenticationDetailsSource().buildDetails(request));

                        SecurityContextHolder.getContext().setAuthentication(authToken);
                    } else {
                        writeInvalidToken(response, request);
                        return;
                    }
                }
            } catch (UsernameNotFoundException | JwtException | IllegalArgumentException exception) {
                writeInvalidToken(response, request);
                return;
            }

            filterChain.doFilter(request, response);

        } finally {
            TenantContext.clear();
        }
    }

    private void writeInvalidToken(
            HttpServletResponse response,
            HttpServletRequest request) throws IOException {
        writeProblem(response, request, HttpStatus.UNAUTHORIZED, "invalid-token", "Invalid token",
                "The access token is invalid.", true);
    }

    private void writeAuthenticationServiceUnavailable(
            HttpServletResponse response,
            HttpServletRequest request) throws IOException {
        writeProblem(response, request, HttpStatus.SERVICE_UNAVAILABLE,
                "authentication-service-unavailable", "Authentication service unavailable",
                "Authentication service is temporarily unavailable.", false);
    }

    private void writeProblem(
            HttpServletResponse response,
            HttpServletRequest request,
            HttpStatus status,
            String code,
            String title,
            String detail,
            boolean bearerChallenge) throws IOException {
        SecurityContextHolder.clearContext();
        if (response.isCommitted()) {
            return;
        }
        if (bearerChallenge && response.getHeader(HttpHeaders.WWW_AUTHENTICATE) == null) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        }
        ProblemDetail problemDetail = problemDetailFactory.create(
                status, code, title, detail, URI.create(request.getRequestURI()));
        problemDetailResponseWriter.write(response, problemDetail);
    }
}
