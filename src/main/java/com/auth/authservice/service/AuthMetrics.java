package com.auth.authservice.service;

import java.util.concurrent.atomic.AtomicReference;

import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import com.auth.authservice.repository.MembershipRequestRepository;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;

@Component
public class AuthMetrics {
    private static final Logger LOGGER = LoggerFactory.getLogger(AuthMetrics.class);

    private final Counter successfulLogins;
    private final Counter failedLogins;
    private final Counter refreshReuse;
    private final MembershipRequestRepository membershipRequestRepository;
    private final AtomicReference<Double> pendingMembershipRequests = new AtomicReference<>(Double.NaN);

    @Value("${AUTH_METRICS_MEMBERSHIP_REFRESH_MS:30000}")
    private long refreshDelayMs = 30000;

    @Value("${AUTH_METRICS_MEMBERSHIP_INITIAL_DELAY_MS:0}")
    private long initialDelayMs;

    public AuthMetrics(MeterRegistry meterRegistry, MembershipRequestRepository membershipRequestRepository) {
        this.membershipRequestRepository = membershipRequestRepository;
        successfulLogins = Counter.builder("auth.logins.success").register(meterRegistry);
        failedLogins = Counter.builder("auth.logins.failed").register(meterRegistry);
        refreshReuse = Counter.builder("auth.refresh.reuse").register(meterRegistry);
        Gauge.builder("auth.membership.pending", this, metrics -> metrics.pendingMembershipRequests.get())
                .description("Pending membership requests across all tenants")
                .register(meterRegistry);
    }

    @PostConstruct
    void validateSchedulingProperties() {
        if (refreshDelayMs <= 0) {
            throw new IllegalArgumentException("AUTH_METRICS_MEMBERSHIP_REFRESH_MS must be positive");
        }
        if (initialDelayMs < 0) {
            throw new IllegalArgumentException("AUTH_METRICS_MEMBERSHIP_INITIAL_DELAY_MS must not be negative");
        }
    }

    @Scheduled(fixedDelayString = "${AUTH_METRICS_MEMBERSHIP_REFRESH_MS:30000}",
            initialDelayString = "${AUTH_METRICS_MEMBERSHIP_INITIAL_DELAY_MS:0}")
    public void refreshPendingMembershipRequests() {
        try {
            pendingMembershipRequests.set((double) membershipRequestRepository.count());
        } catch (DataAccessException exception) {
            LOGGER.warn("Unable to refresh pending membership request metric; retaining the last value", exception);
        }
    }

    double pendingMembershipRequestsValue() {
        return pendingMembershipRequests.get();
    }

    public void recordSuccessfulLogin() {
        successfulLogins.increment();
    }

    public void recordFailedLogin() {
        failedLogins.increment();
    }

    public void recordRefreshReuse() {
        refreshReuse.increment();
    }
}
