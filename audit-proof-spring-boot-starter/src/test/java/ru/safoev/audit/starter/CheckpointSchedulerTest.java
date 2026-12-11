package ru.safoev.audit.starter;

import org.junit.jupiter.api.Test;
import ru.safoev.audit.core.AuditContextProvider;
import ru.safoev.audit.core.AuditKeyProvider;
import ru.safoev.audit.core.AuditTrail;
import ru.safoev.audit.core.CheckpointService;
import ru.safoev.audit.core.DefaultAuditTrail;
import ru.safoev.audit.core.HashChain;
import ru.safoev.audit.core.IdGenerator;
import ru.safoev.audit.core.InMemoryAuditEventStore;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class CheckpointSchedulerTest {

    @Test
    void createsCheckpointsAndCallsAnchor() throws Exception {
        InMemoryAuditEventStore store = new InMemoryAuditEventStore();
        Clock clock = Clock.systemUTC();
        AuditTrail trail = new DefaultAuditTrail(
                "default", store, new HashChain(), clock, IdGenerator.random(), AuditContextProvider.empty()
        );
        trail.success("TEST", null, null, Map.of());

        CheckpointService checkpointService = new CheckpointService(
                store, new TestKeyProvider(), clock, IdGenerator.random()
        );
        AtomicInteger anchored = new AtomicInteger();
        CheckpointScheduler scheduler = new CheckpointScheduler(
                checkpointService,
                "default",
                Duration.ZERO,
                Duration.ofMillis(20),
                checkpoint -> anchored.incrementAndGet()
        );

        scheduler.start();
        try {
            waitUntil(() -> !store.findCheckpoints("default").isEmpty() && anchored.get() > 0);
        } finally {
            scheduler.stop();
        }

        assertThat(store.findCheckpoints("default")).isNotEmpty();
        assertThat(anchored.get()).isPositive();
        assertThat(scheduler.isRunning()).isFalse();
    }

    @Test
    void startsWithoutCheckpointService() {
        CheckpointScheduler scheduler = new CheckpointScheduler(
                null,
                "default",
                Duration.ZERO,
                Duration.ofSeconds(1),
                null
        );

        scheduler.start();
        assertThat(scheduler.isRunning()).isTrue();
        scheduler.stop();
        assertThat(scheduler.isRunning()).isFalse();
    }

    private static void waitUntil(CheckCondition condition) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos();
        while (!condition.evaluate() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
    }

    @FunctionalInterface
    private interface CheckCondition {
        boolean evaluate();
    }

    private static final class TestKeyProvider implements AuditKeyProvider {

        private final KeyPair keyPair;

        private TestKeyProvider() {
            try {
                this.keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("Cannot generate Ed25519 key", e);
            }
        }

        @Override
        public String keyId() {
            return "test-key";
        }

        @Override
        public PrivateKey signingKey() {
            return keyPair.getPrivate();
        }

        @Override
        public Optional<PublicKey> verificationKey(String keyId) {
            return "test-key".equals(keyId) ? Optional.of(keyPair.getPublic()) : Optional.empty();
        }
    }
}
