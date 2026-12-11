package ru.safoev.audit.starter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditCheckpointAnchor;
import ru.safoev.audit.core.CheckpointService;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Creates checkpoints periodically without requiring application-wide
 * scheduling support.
 *
 * <p>The scheduler uses a single daemon thread. Failures are logged and the
 * next run is attempted; an empty chain is a normal condition and is skipped.
 * When an {@link AuditCheckpointAnchor} bean is present it is called after
 * each checkpoint is persisted.
 */
public class CheckpointScheduler implements SmartLifecycle {

    private static final Logger log = LoggerFactory.getLogger(CheckpointScheduler.class);

    private final CheckpointService checkpointService;
    private final String chainId;
    private final Duration initialDelay;
    private final Duration fixedDelay;
    private final AuditCheckpointAnchor anchor;

    private volatile boolean running;
    private ScheduledExecutorService executor;

    public CheckpointScheduler(
            CheckpointService checkpointService,
            String chainId,
            Duration initialDelay,
            Duration fixedDelay,
            AuditCheckpointAnchor anchor
    ) {
        this.checkpointService = checkpointService;
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (initialDelay == null || initialDelay.isNegative()) {
            throw new IllegalArgumentException("initialDelay must be >= 0");
        }
        if (fixedDelay == null || fixedDelay.isZero() || fixedDelay.isNegative()) {
            throw new IllegalArgumentException("fixedDelay must be > 0");
        }
        this.chainId = chainId;
        this.initialDelay = initialDelay;
        this.fixedDelay = fixedDelay;
        this.anchor = anchor;
    }

    @Override
    public void start() {
        if (running) {
            return;
        }
        running = true;
        if (checkpointService == null) {
            log.warn("Checkpoint scheduler is enabled but no CheckpointService is available. "
                    + "Provide an AuditKeyProvider to enable checkpoints.");
            return;
        }

        executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "audit-proof-checkpoint");
            thread.setDaemon(true);
            return thread;
        });
        executor.scheduleWithFixedDelay(
                this::createCheckpoint,
                Math.max(0, initialDelay.toMillis()),
                Math.max(1, fixedDelay.toMillis()),
                TimeUnit.MILLISECONDS
        );
        log.info("Checkpoint scheduler started for chain '{}' (initial delay {}, fixed delay {})",
                chainId, initialDelay, fixedDelay);
    }

    @Override
    public void stop() {
        running = false;
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    @Override
    public int getPhase() {
        return 0;
    }

    private void createCheckpoint() {
        try {
            var checkpoint = checkpointService.createCheckpointIfPresent(chainId);
            if (checkpoint.isEmpty()) {
                log.debug("Skipping checkpoint for empty chain '{}'", chainId);
                return;
            }
            AuditCheckpoint created = checkpoint.get();
            log.info("Created audit checkpoint for chain '{}' at sequence {}",
                    chainId, created.sequence());
            if (anchor != null) {
                try {
                    anchor.anchor(created);
                    log.info("Anchored audit checkpoint {} externally", created.id());
                } catch (Exception e) {
                    log.error("Failed to anchor audit checkpoint {}; it remains stored locally",
                            created.id(), e);
                }
            }
        } catch (Exception e) {
            log.error("Failed to create audit checkpoint for chain '{}'", chainId, e);
        }
    }

    @Override
    public String toString() {
        return "CheckpointScheduler{chainId='" + chainId + "', fixedDelay=" + fixedDelay + '}';
    }
}
