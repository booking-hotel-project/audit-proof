package ru.safoev.audit.web;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditEventFilter;
import ru.safoev.audit.core.AuditOutcome;
import ru.safoev.audit.core.AuditQueryService;
import ru.safoev.audit.core.AuditVerifier;
import ru.safoev.audit.core.ChainState;
import ru.safoev.audit.core.PageResult;
import ru.safoev.audit.core.VerificationResult;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuditControllerTest {

    private AuditQueryService queryService;
    private AuditVerifier verifier;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        queryService = mock(AuditQueryService.class);
        verifier = mock(AuditVerifier.class);
        mockMvc = MockMvcBuilders
                .standaloneSetup(new AuditController(queryService, verifier))
                .setControllerAdvice(new AuditWebExceptionHandler())
                .build();
    }

    @Test
    void returnsPagedEvents() throws Exception {
        AuditEvent event = new AuditEvent(
                UUID.randomUUID(),
                "orders",
                1,
                "ORDER_CREATED",
                AuditOutcome.SUCCESS,
                UUID.randomUUID(),
                null,
                "req-1",
                "127.0.0.1",
                "test-agent",
                null,
                Map.of("orderId", "42"),
                ChainState.GENESIS_HASH,
                "a".repeat(64),
                Instant.parse("2026-01-01T00:00:00Z")
        );
        when(queryService.find(any(AuditEventFilter.class)))
                .thenReturn(new PageResult<>(List.of(event), 0, 50, 1));

        mockMvc.perform(get("/audit/events").param("chainId", "orders"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].eventType").value("ORDER_CREATED"))
                .andExpect(jsonPath("$.items[0].details.orderId").value("42"))
                .andExpect(jsonPath("$.total").value(1));
    }

    @Test
    void returnsVerificationReport() throws Exception {
        when(verifier.verify("orders"))
                .thenReturn(VerificationResult.valid("orders", 3, 1));

        mockMvc.perform(get("/audit/verify").param("chainId", "orders"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.chainId").value("orders"))
                .andExpect(jsonPath("$.checkedEvents").value(3))
                .andExpect(jsonPath("$.checkedCheckpoints").value(1));
    }

    @Test
    void returnsCheckpoints() throws Exception {
        AuditCheckpoint checkpoint = new AuditCheckpoint(
                UUID.randomUUID(),
                "orders",
                3,
                "b".repeat(64),
                "c2lnbmF0dXJl",
                "key-1",
                Instant.parse("2026-01-01T00:00:00Z")
        );
        when(queryService.findCheckpoints("orders")).thenReturn(List.of(checkpoint));

        mockMvc.perform(get("/audit/checkpoints").param("chainId", "orders"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].keyId").value("key-1"))
                .andExpect(jsonPath("$[0].sequence").value(3));
    }

    @Test
    void rejectsInvalidPageSize() throws Exception {
        mockMvc.perform(get("/audit/events").param("size", "0"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void rejectsInvalidUuid() throws Exception {
        mockMvc.perform(get("/audit/events").param("actorId", "not-a-uuid"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }
}
