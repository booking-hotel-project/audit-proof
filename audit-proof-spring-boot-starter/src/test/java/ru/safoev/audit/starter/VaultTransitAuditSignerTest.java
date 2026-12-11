package ru.safoev.audit.starter;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditContextProvider;
import ru.safoev.audit.core.AuditSignatureAlgorithm;
import ru.safoev.audit.core.CheckpointService;
import ru.safoev.audit.core.CheckpointVerifier;
import ru.safoev.audit.core.DefaultAuditTrail;
import ru.safoev.audit.core.HashChain;
import ru.safoev.audit.core.IdGenerator;
import ru.safoev.audit.core.InMemoryAuditEventStore;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class VaultTransitAuditSignerTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void signsThroughVaultTransitAndVerifiesCheckpoint() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String publicPem = pem("PUBLIC KEY", keyPair.getPublic().getEncoded());

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/transit/keys/audit-key", exchange ->
                respond(exchange, 200, objectMapper.writeValueAsString(Map.of(
                        "data", Map.of("keys", Map.of("1", Map.of("public_key", publicPem)))
                )))
        );
        server.createContext("/v1/transit/sign/audit-key", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String input = objectMapper.readTree(body).path("input").asText();
            byte[] payload = Base64.getDecoder().decode(input);
            byte[] signature = AuditSignatureAlgorithm.ED25519.sign(keyPair.getPrivate(), payload);
            String encoded = "vault:v1:" + Base64.getEncoder().encodeToString(signature);
            respond(exchange, 200, objectMapper.writeValueAsString(Map.of(
                    "data", Map.of("signature", encoded)
            )));
        });
        server.start();

        VaultTransitAuditSigner signer = new VaultTransitAuditSigner(
                "vault-key",
                AuditSignatureAlgorithm.ED25519,
                "http://127.0.0.1:" + server.getAddress().getPort(),
                "test-token",
                "transit",
                "audit-key"
        );

        InMemoryAuditEventStore store = new InMemoryAuditEventStore();
        DefaultAuditTrail trail = new DefaultAuditTrail(
                "default",
                store,
                new HashChain(),
                Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC),
                IdGenerator.random(),
                AuditContextProvider.empty()
        );
        trail.success("TEST", null, null, Map.of());
        AuditCheckpoint checkpoint = new CheckpointService(
                store,
                signer,
                Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC),
                IdGenerator.random()
        ).createCheckpoint("default");

        assertThat(signer.algorithm()).isEqualTo("Ed25519");
        assertThat(signer.verificationKey("vault-key")).isPresent();
        assertThat(new CheckpointVerifier(signer).verify(checkpoint)).isTrue();
    }

    @Test
    void rejectsNonEd25519AlgorithmForVaultAdapter() {
        assertThatThrownBy(() -> new VaultTransitAuditSigner(
                "vault-key",
                AuditSignatureAlgorithm.ECDSA_P256_SHA256,
                "http://127.0.0.1:8200",
                "token",
                "transit",
                "key"
        )).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Ed25519");
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static String pem(String type, byte[] encoded) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded);
        return "-----BEGIN " + type + "-----\n"
                + base64
                + "\n-----END " + type + "-----\n";
    }
}
