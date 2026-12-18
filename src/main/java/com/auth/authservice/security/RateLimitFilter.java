package com.auth.authservice.security;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.time.Duration;
import java.util.List;

import org.jspecify.annotations.NonNull;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.dao.TransientDataAccessResourceException;
import org.springframework.data.redis.RedisSystemException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.auth.authservice.exception.ProblemDetailFactory;
import com.auth.authservice.exception.ProblemDetailResponseWriter;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class RateLimitFilter extends OncePerRequestFilter {
    private static final List<LimitedEndpoint> LIMITED_ENDPOINTS = List.of(
            new LimitedEndpoint(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/auth/login"),
                    new Limit("login", 5, Duration.ofMinutes(1))),
            new LimitedEndpoint(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/auth/refresh"),
                    new Limit("refresh", 10, Duration.ofMinutes(1))),
            new LimitedEndpoint(PlatformAdminRequestMatchers.TENANT_CREATION,
                    new Limit("tenant-creation", 3, Duration.ofHours(1))),
            new LimitedEndpoint(PathPatternRequestMatcher.withDefaults()
                    .matcher(HttpMethod.POST, "/auth/membership-requests"),
                    new Limit("membership-request", 3, Duration.ofHours(1))));

    private final RateLimitService rateLimitService;
    private final ProblemDetailFactory problemDetailFactory;
    private final ProblemDetailResponseWriter problemDetailResponseWriter;
    private final MeterRegistry meterRegistry;

    public RateLimitFilter(
            RateLimitService rateLimitService,
            ProblemDetailFactory problemDetailFactory,
            ProblemDetailResponseWriter problemDetailResponseWriter,
            MeterRegistry meterRegistry) {
        this.rateLimitService = rateLimitService;
        this.problemDetailFactory = problemDetailFactory;
        this.problemDetailResponseWriter = problemDetailResponseWriter;
        this.meterRegistry = meterRegistry;
    }

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {
        Limit limit = resolveLimit(request);
        if (limit == null) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            if (!rateLimitService.isAllowed(limit.bucket(), normalizedClientAddress(request.getRemoteAddr()),
                    limit.maxRequests(), limit.window())) {
                Counter.builder("auth.rate_limit.rejected").tag("operation", limit.bucket()).register(meterRegistry)
                        .increment();
                if (!response.isCommitted()) {
                    response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(limit.window().toSeconds()));
                }
                writeProblem(request, response, HttpStatus.TOO_MANY_REQUESTS,
                        "rate-limit-exceeded", "Too many requests", "Too many requests. Try again later.");
                return;
            }
        } catch (DataAccessResourceFailureException | TransientDataAccessResourceException
                | QueryTimeoutException | RedisSystemException exception) {
            Counter.builder("auth.rate_limit.errors").tag("operation", limit.bucket()).register(meterRegistry)
                    .increment();
            writeProblem(request, response, HttpStatus.SERVICE_UNAVAILABLE,
                    "rate-limit-service-unavailable", "Rate limit service unavailable",
                    "Rate limiting service is temporarily unavailable.");
            return;
        }

        filterChain.doFilter(request, response);
    }

    private Limit resolveLimit(HttpServletRequest request) {
        for (LimitedEndpoint endpoint : LIMITED_ENDPOINTS) {
            if (endpoint.matcher().matches(request)) {
                return endpoint.limit();
            }
        }
        return null;
    }

    private String normalizedClientAddress(String address) {
        if (address == null)
            return "invalid-client-address";
        String literal = address.replace("[", "").replace("]", "");
        if (!isIpv4Literal(literal) && !(literal.contains(":") && literal.matches("[0-9A-Fa-f:.]+"))) {
            return "invalid-client-address";
        }
        try {
            return InetAddress.getByName(literal).getHostAddress();
        } catch (java.net.UnknownHostException exception) {
            return "invalid-client-address";
        }
    }

    private boolean isIpv4Literal(String value) {
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4)
            return false;
        for (String octet : octets) {
            try {
                if (octet.isEmpty() || (octet.length() > 1 && octet.startsWith("0"))
                        || Integer.parseInt(octet) > 255)
                    return false;
            } catch (NumberFormatException exception) {
                return false;
            }
        }
        return true;
    }

    private void writeProblem(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpStatus status,
            String code,
            String title,
            String detail) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        ProblemDetail problemDetail = problemDetailFactory.create(
                status, code, title, detail, URI.create(request.getRequestURI()));
        problemDetailResponseWriter.write(response, problemDetail);
    }

    private record Limit(String bucket, int maxRequests, Duration window) {
    }

    private record LimitedEndpoint(RequestMatcher matcher, Limit limit) {
    }
}
