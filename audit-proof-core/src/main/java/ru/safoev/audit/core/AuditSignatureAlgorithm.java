package ru.safoev.audit.core;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.interfaces.ECKey;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Supported checkpoint signature algorithms.
 *
 * <p>Algorithm ids are stored in checkpoints and are part of the signed
 * payload for format version 2. They must never be silently inferred from an
 * untrusted database value.
 */
public enum AuditSignatureAlgorithm {

    ED25519("Ed25519", "Ed25519", "Ed25519", null),
    ECDSA_P256_SHA256("ECDSA_P256_SHA256", "SHA256withECDSA", "EC", null),
    ECDSA_P384_SHA384("ECDSA_P384_SHA384", "SHA384withECDSA", "EC", null),
    ECDSA_P521_SHA512("ECDSA_P521_SHA512", "SHA512withECDSA", "EC", null),
    RSA_PSS_SHA256(
            "RSA_PSS_SHA256",
            "RSASSA-PSS",
            "RSA",
            new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)
    ),
    RSA_PSS_SHA384(
            "RSA_PSS_SHA384",
            "RSASSA-PSS",
            "RSA",
            new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1)
    ),
    RSA_PSS_SHA512(
            "RSA_PSS_SHA512",
            "RSASSA-PSS",
            "RSA",
            new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1)
    );

    private static final Map<String, AuditSignatureAlgorithm> BY_ID =
            Stream.of(values()).collect(Collectors.toUnmodifiableMap(
                    algorithm -> algorithm.id.toLowerCase(Locale.ROOT),
                    Function.identity()
            ));

    private final String id;
    private final String jcaName;
    private final String keyAlgorithm;
    private final PSSParameterSpec pssParameters;

    AuditSignatureAlgorithm(String id, String jcaName, String keyAlgorithm, PSSParameterSpec pssParameters) {
        this.id = id;
        this.jcaName = jcaName;
        this.keyAlgorithm = keyAlgorithm;
        this.pssParameters = pssParameters;
    }

    public String id() {
        return id;
    }

    public String jcaName() {
        return jcaName;
    }

    public String keyAlgorithm() {
        return keyAlgorithm;
    }

    public byte[] sign(PrivateKey key, byte[] payload) {
        if (key == null) {
            throw new IllegalArgumentException("private key must not be null");
        }
        if (!supports(key)) {
            throw new IllegalArgumentException(
                    "Key algorithm " + key.getAlgorithm() + " does not match " + id
            );
        }
        try {
            Signature signature = Signature.getInstance(jcaName);
            if (pssParameters != null) {
                signature.setParameter(pssParameters);
            }
            signature.initSign(key);
            signature.update(payload);
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign checkpoint with " + id, e);
        }
    }

    public boolean verify(PublicKey key, byte[] payload, byte[] signatureBytes) {
        if (key == null || signatureBytes == null || !supports(key)) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance(jcaName);
            if (pssParameters != null) {
                verifier.setParameter(pssParameters);
            }
            verifier.initVerify(key);
            verifier.update(payload);
            return verifier.verify(signatureBytes);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    public boolean supports(Key key) {
        if (key == null) {
            return false;
        }
        if (this == ED25519) {
            return "Ed25519".equalsIgnoreCase(key.getAlgorithm())
                    || "EdDSA".equalsIgnoreCase(key.getAlgorithm());
        }
        if (this == ECDSA_P256_SHA256) {
            return supportsEc(key, 256);
        }
        if (this == ECDSA_P384_SHA384) {
            return supportsEc(key, 384);
        }
        if (this == ECDSA_P521_SHA512) {
            return supportsEc(key, 521);
        }
        return keyAlgorithm.equalsIgnoreCase(key.getAlgorithm());
    }

    private static boolean supportsEc(Key key, int fieldSize) {
        return key instanceof ECKey ec
                && ec.getParams().getCurve().getField().getFieldSize() == fieldSize;
    }

    public static AuditSignatureAlgorithm fromId(String id) {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("algorithm id must not be blank");
        }
        AuditSignatureAlgorithm algorithm = BY_ID.get(id.trim().toLowerCase(Locale.ROOT));
        if (algorithm == null) {
            throw new IllegalArgumentException("Unsupported audit signature algorithm: " + id);
        }
        return algorithm;
    }

    public static boolean isSupported(String id) {
        return id != null && BY_ID.containsKey(id.trim().toLowerCase(Locale.ROOT));
    }
}
