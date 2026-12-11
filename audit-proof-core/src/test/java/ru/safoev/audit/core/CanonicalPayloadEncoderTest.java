package ru.safoev.audit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;

class CanonicalPayloadEncoderTest {

    private static final Instant OCCURRED_AT = Instant.parse("2026-01-01T00:00:00Z");
    private static final UUID ACTOR_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID TARGET_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

    @Test
    void shouldBeDeterministic() {
        AuditEventDraft draft = draft(Map.of("a", "1", "b", "2"));

        byte[] first = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft);
        byte[] second = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft);

        assertThat(first).isEqualTo(second);
    }

    @Test
    void shouldIgnoreDetailsIterationOrder() {
        Map<String, String> firstOrder = new LinkedHashMap<>();
        firstOrder.put("b", "2");
        firstOrder.put("a", "1");

        Map<String, String> secondOrder = new LinkedHashMap<>();
        secondOrder.put("a", "1");
        secondOrder.put("b", "2");

        byte[] first = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft(firstOrder));
        byte[] second = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft(secondOrder));

        assertThat(first).isEqualTo(second);
    }

    @Test
    void shouldChangeWhenDetailsValueChanges() {
        byte[] first = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft(Map.of("a", "1")));
        byte[] second = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft(Map.of("a", "2")));

        assertThat(first).isNotEqualTo(second);
    }

    @Test
    void shouldDistinguishAbsentKeyFromEmptyValue() {
        byte[] absent = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft(Map.of()));
        byte[] empty = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft(Map.of("a", "")));

        assertThat(absent).isNotEqualTo(empty);
    }

    @Test
    void shouldBindPayloadToChainAndSequence() {
        AuditEventDraft draft = draft(Map.of("a", "1"));

        byte[] base = CanonicalPayloadEncoder.encode(
                "default", 1, ChainState.GENESIS_HASH, draft);
        byte[] otherChain = CanonicalPayloadEncoder.encode(
                "tenant-2", 1, ChainState.GENESIS_HASH, draft);
        byte[] otherSequence = CanonicalPayloadEncoder.encode(
                "default", 2, ChainState.GENESIS_HASH, draft);

        assertThat(base).isNotEqualTo(otherChain);
        assertThat(base).isNotEqualTo(otherSequence);
    }

    @Test
    void shouldRejectInvalidPreviousHash() {
        AuditEventDraft draft = draft(Map.of("a", "1"));

        assertThatThrownBy(() -> CanonicalPayloadEncoder.encode(
                "default", 1, "not-a-hash", draft))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("prevHash");
    }

    private AuditEventDraft draft(Map<String, String> details) {
        return new AuditEventDraft(
                "USER_REGISTERED",
                AuditOutcome.SUCCESS,
                ACTOR_ID,
                TARGET_ID,
                "request-1",
                "127.0.0.1",
                "JUnit",
                null,
                details,
                OCCURRED_AT
        );
    }
}
