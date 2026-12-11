package ru.safoev.audit.starter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import ru.safoev.audit.core.AuditSignatureAlgorithm;
import ru.safoev.audit.core.AuditSigner;
import ru.safoev.audit.core.PemAuditSigner;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * HashiCorp Vault Transit signer.
 *
 * <p>The private key stays inside Vault. This adapter currently supports
 * Ed25519 Transit keys; other algorithms should use a dedicated adapter or a
 * custom {@link AuditSigner}.
 */
public final class VaultTransitAuditSigner implements AuditSigner {

    private final String keyId;
    private final AuditSignatureAlgorithm algorithm;
    private final URI baseUri;
    private final String token;
    private final String mount;
    private final String keyName;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final PublicKey publicKey;

    public VaultTransitAuditSigner(
            String keyId,
            AuditSignatureAlgorithm algorithm,
            String uri,
            String token,
            String mount,
            String keyName
    ) {
        if (algorithm != AuditSignatureAlgorithm.ED25519) {
            throw new IllegalArgumentException(
                    "Vault Transit adapter currently supports Ed25519 only; requested " + algorithm.id()
            );
        }
        this.keyId = requireText(keyId, "keyId");
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm must not be null");
        this.baseUri = URI.create(requireText(uri, "uri").replaceAll("/+$", ""));
        this.token = requireText(token, "token");
        this.mount = requireText(mount, "mount");
        this.keyName = requireText(keyName, "keyName");
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        this.objectMapper = new ObjectMapper();
        this.publicKey = loadPublicKey();
    }

    @Override
    public String keyId() {
        return keyId;
    }

    @Override
    public String algorithm() {
        return algorithm.id();
    }

    @Override
    public byte[] sign(byte[] payload) {
        try {
            String body = objectMapper.writeValueAsString(Map.of(
                    "input", Base64.getEncoder().encodeToString(payload)
            ));
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUri + "/v1/" + mount + "/sign/" + path(keyName)))
                    .timeout(Duration.ofSeconds(10))
                    .header("X-Vault-Token", token)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> response = httpClient.send(
                    request,
                    HttpResponse.BodyHandlers.ofString()
            );
            if (response.statusCode() / 100 != 2) {
                throw new IllegalStateException(
                        "Vault Transit sign failed with HTTP " + response.statusCode()
                );
            }
            String signature = objectMapper.readTree(response.body())
                    .path("data").path("signature").asText(null);
            if (signature == null || !signature.contains(":")) {
                throw new IllegalStateException("Vault Transit returned no signature");
            }
            int separator = signature.lastIndexOf(':');
            return Base64.getDecoder().decode(signature.substring(separator + 1));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Vault Transit sign request interrupted", e);
        } catch (IOException e) {
            throw new IllegalStateException("Vault Transit sign request failed", e);
        }
    }

    @Override
    public Optional<PublicKey> verificationKey(String keyId) {
        return this.keyId.equals(keyId) ? Optional.of(publicKey) : Optional.empty();
    }

    private PublicKey loadPublicKey() {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(baseUri + "/v1/" + mount + "/keys/" + path(keyName)))
                    .timeout(Duration.ofSeconds(10))
                    .header("X-Vault-Token", token)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(
                    request,
                    HttpResponse.BodyHandlers.ofString()
            );
            if (response.statusCode() / 100 != 2) {
                throw new IllegalStateException(
                        "Vault Transit key lookup failed with HTTP " + response.statusCode()
                );
            }
            JsonNode keys = objectMapper.readTree(response.body())
                    .path("data").path("keys");
            JsonNode latest = null;
            long latestVersion = -1;
            Iterator<Map.Entry<String, JsonNode>> fields = keys.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                try {
                    long version = Long.parseLong(field.getKey());
                    if (version > latestVersion) {
                        latestVersion = version;
                        latest = field.getValue();
                    }
                } catch (NumberFormatException ignored) {
                    // Ignore unexpected metadata fields.
                }
            }
            if (latest == null) {
                throw new IllegalStateException("Vault Transit returned no key versions");
            }
            String pem = latest.path("public_key").asText(null);
            if (pem == null || pem.isBlank()) {
                throw new IllegalStateException("Vault Transit returned no public key");
            }
            PublicKey key = PemAuditSigner.parsePublicKey(pem, algorithm);
            if (!algorithm.supports(key)) {
                throw new IllegalStateException("Vault key type does not match " + algorithm.id());
            }
            return key;
        } catch (IOException e) {
            throw new IllegalStateException("Vault Transit key request failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Vault Transit key request interrupted", e);
        }
    }

    private static String path(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value.trim();
    }
}
