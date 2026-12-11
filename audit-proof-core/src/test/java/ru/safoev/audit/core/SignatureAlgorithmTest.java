package ru.safoev.audit.core;

import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SignatureAlgorithmTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);

    @Test
    void signsAndVerifiesSupportedAlgorithms() throws Exception {
        assertAlgorithm(AuditSignatureAlgorithm.ED25519, generateEd25519());
        assertAlgorithm(AuditSignatureAlgorithm.ECDSA_P256_SHA256, generateEc("secp256r1"));
        assertAlgorithm(AuditSignatureAlgorithm.ECDSA_P384_SHA384, generateEc("secp384r1"));
        assertAlgorithm(AuditSignatureAlgorithm.RSA_PSS_SHA256, generateRsa(2048));
    }

    @Test
    void legacyCheckpointDefaultsToVersionOneEd25519() {
        AuditCheckpoint checkpoint = new AuditCheckpoint(
                UUID.randomUUID(),
                "default",
                1,
                "a".repeat(64),
                "c2lnbmF0dXJl",
                "key-1",
                CLOCK.instant()
        );

        assertThat(checkpoint.algorithm()).isEqualTo("Ed25519");
        assertThat(checkpoint.payloadVersion()).isEqualTo(1);
    }

    @Test
    void rejectsUnknownAlgorithm() {
        assertThatThrownBy(() -> AuditSignatureAlgorithm.fromId("unknown"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unsupported");
    }

    @Test
    void unknownAlgorithmIsInvalidWithoutThrowing() throws Exception {
        KeyPair keyPair = generateEd25519();
        PemAuditSigner signer = new PemAuditSigner(
                "key-1", AuditSignatureAlgorithm.ED25519,
                keyPair.getPrivate(), Map.of("key-1", keyPair.getPublic())
        );
        AuditCheckpoint checkpoint = new AuditCheckpoint(
                UUID.randomUUID(), "default", 1, "a".repeat(64),
                "c2lnbmF0dXJl", "key-1", CLOCK.instant(), "UNKNOWN", 2
        );

        assertThat(new CheckpointVerifier(signer).verify(checkpoint)).isFalse();
    }

    @Test
    void rejectsWrongEcCurveForAlgorithm() throws Exception {
        KeyPair p384 = generateEc("secp384r1");

        assertThatThrownBy(() -> new PemAuditSigner(
                "p256-key",
                AuditSignatureAlgorithm.ECDSA_P256_SHA256,
                p384.getPrivate(),
                Map.of("p256-key", p384.getPublic())
        )).isInstanceOf(IllegalArgumentException.class);
    }

    private static void assertAlgorithm(AuditSignatureAlgorithm algorithm, KeyPair keyPair) {
        PemAuditSigner signer = new PemAuditSigner(
                "key-" + algorithm.id(),
                algorithm,
                keyPair.getPrivate(),
                Map.of("key-" + algorithm.id(), keyPair.getPublic())
        );
        InMemoryAuditEventStore store = new InMemoryAuditEventStore();
        DefaultAuditTrail trail = new DefaultAuditTrail(
                "default", store, new HashChain(), CLOCK, IdGenerator.random(), AuditContextProvider.empty()
        );
        trail.success("TEST", null, null, Map.of());
        CheckpointService service = new CheckpointService(store, signer, CLOCK, IdGenerator.random());

        AuditCheckpoint checkpoint = service.createCheckpoint("default");

        assertThat(checkpoint.algorithm()).isEqualTo(algorithm.id());
        assertThat(checkpoint.payloadVersion()).isEqualTo(2);
        assertThat(new CheckpointVerifier(signer).verify(checkpoint)).isTrue();
        assertThat(new AuditVerifier(store, new HashChain(), new CheckpointVerifier(signer))
                .verify("default").valid()).isTrue();
    }

    private static KeyPair generateEd25519() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    private static KeyPair generateEc(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static KeyPair generateRsa(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair();
    }
}
