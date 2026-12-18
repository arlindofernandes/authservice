package com.auth.authservice.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.test.util.ReflectionTestUtils;

import com.auth.authservice.repository.MembershipRequestRepository;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

class AuthMetricsTest {
    @Test
    void gaugeReadsTheInMemorySnapshotWithoutCallingTheRepository() {
        MembershipRequestRepository repository = org.mockito.Mockito.mock(MembershipRequestRepository.class);
        SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
        AuthMetrics metrics = new AuthMetrics(meterRegistry, repository);

        assertThat(metrics.pendingMembershipRequestsValue()).isNaN();
        assertThat(meterRegistry.get("auth.membership.pending").gauge().value()).isNaN();
        verify(repository, never()).count();
    }

    @Test
    void refreshStoresTheLatestCount() {
        MembershipRequestRepository repository = org.mockito.Mockito.mock(MembershipRequestRepository.class);
        when(repository.count()).thenReturn(4L);
        AuthMetrics metrics = new AuthMetrics(new SimpleMeterRegistry(), repository);

        metrics.refreshPendingMembershipRequests();

        assertThat(metrics.pendingMembershipRequestsValue()).isEqualTo(4.0);
    }

    @Test
    void refreshFailureRetainsTheLastValue() {
        MembershipRequestRepository repository = org.mockito.Mockito.mock(MembershipRequestRepository.class);
        when(repository.count()).thenReturn(4L)
                .thenThrow(new DataAccessResourceFailureException("database unavailable"))
                .thenReturn(2L);
        AuthMetrics metrics = new AuthMetrics(new SimpleMeterRegistry(), repository);

        metrics.refreshPendingMembershipRequests();
        metrics.refreshPendingMembershipRequests();
        metrics.refreshPendingMembershipRequests();

        assertThat(metrics.pendingMembershipRequestsValue()).isEqualTo(2.0);
    }

    @Test
    void rejectsInvalidSchedulingProperties() {
        MembershipRequestRepository repository = org.mockito.Mockito.mock(MembershipRequestRepository.class);
        AuthMetrics metrics = new AuthMetrics(new SimpleMeterRegistry(), repository);

        ReflectionTestUtils.setField(metrics, "refreshDelayMs", 0L);
        assertThatThrownBy(metrics::validateSchedulingProperties)
                .isInstanceOf(IllegalArgumentException.class);

        ReflectionTestUtils.setField(metrics, "refreshDelayMs", 1L);
        ReflectionTestUtils.setField(metrics, "initialDelayMs", -1L);
        assertThatThrownBy(metrics::validateSchedulingProperties)
                .isInstanceOf(IllegalArgumentException.class);
    }
}
