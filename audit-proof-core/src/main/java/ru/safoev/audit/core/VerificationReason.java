package ru.safoev.audit.core;

/**
 * Reason why a chain failed verification.
 */
public enum VerificationReason {
    SEQUENCE_MISMATCH,
    PREV_HASH_MISMATCH,
    HASH_MISMATCH,
    CHECKPOINT_MISSING,
    CHECKPOINT_SIGNATURE_INVALID,
    CHECKPOINT_MISMATCH,
    INVALID_EVENT
}
