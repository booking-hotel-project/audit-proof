package ru.safoev.audit.starter;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.io.Resource;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Configuration for the audit starter.
 */
@ConfigurationProperties(prefix = "audit-proof")
public class AuditProofProperties {

    /**
     * Enables audit trail auto-configuration.
     */
    private boolean enabled = true;

    /**
     * Chain used by the default {@code AuditTrail} bean.
     */
    private String chainId = "default";

    /**
     * Web API configuration.
     */
    private Web web = new Web();

    /**
     * PEM key configuration.
     */
    private Keys keys = new Keys();

    /**
     * Checkpoint scheduling configuration.
     */
    private Checkpoints checkpoints = new Checkpoints();

    /**
     * Request context configuration.
     */
    private Context context = new Context();

    /**
     * Annotation-based auditing configuration.
     */
    private Annotations annotations = new Annotations();

    /**
     * External checkpoint anchor/WORM configuration.
     */
    private Anchor anchor = new Anchor();

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getChainId() {
        return chainId;
    }

    public void setChainId(String chainId) {
        this.chainId = chainId == null ? null : chainId.trim();
    }

    public Web getWeb() {
        return web;
    }

    public void setWeb(Web web) {
        this.web = web;
    }

    public Keys getKeys() {
        return keys;
    }

    public void setKeys(Keys keys) {
        this.keys = keys;
    }

    public Checkpoints getCheckpoints() {
        return checkpoints;
    }

    public void setCheckpoints(Checkpoints checkpoints) {
        this.checkpoints = checkpoints;
    }

    public Anchor getAnchor() {
        return anchor;
    }

    public void setAnchor(Anchor anchor) {
        this.anchor = anchor;
    }

    public Annotations getAnnotations() {
        return annotations;
    }

    public void setAnnotations(Annotations annotations) {
        this.annotations = annotations;
    }

    public Context getContext() {
        return context;
    }

    public void setContext(Context context) {
        this.context = context;
    }

    public static class Web {

        /**
         * Enables the read-only audit HTTP API.
         */
        private boolean enabled = true;

        /**
         * Creates a secure-by-default chain when Spring Security is present.
         */
        private Security security = new Security();

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public Security getSecurity() {
            return security;
        }

        public void setSecurity(Security security) {
            this.security = security;
        }
    }

    public static class Security {

        /**
         * Creates a secure-by-default chain when Spring Security is present.
         * The starter backs off when the application already defines a
         * {@code SecurityFilterChain}.
         */
        private boolean enabled = true;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }
    }

    public static class Keys {

        /**
         * Enables the configured audit signer. Disabled by default so applications
         * can supply their own signer.
         */
        private boolean enabled = false;

        /**
         * If true, startup fails when no AuditSigner bean is configured.
         */
        private boolean required = false;

        /**
         * Key provider: pem, auto, env, keystore, vault, aws-kms or custom.
         */
        private String provider = "pem";

        /**
         * Signature algorithm id, for example Ed25519 or ECDSA_P256_SHA256.
         */
        private String algorithm = "Ed25519";

        /**
         * Local auto-generated key configuration.
         */
        private Auto auto = new Auto();

        /**
         * HashiCorp Vault Transit configuration.
         */
        private Vault vault = new Vault();

        /** Env-based local PEM configuration. */
        private Env env = new Env();

        /** Keystore-based local key configuration. */
        private Keystore keystore = new Keystore();

        /** AWS KMS configuration. */
        private AwsKms awsKms = new AwsKms();

        /**
         * Current signing key id.
         */
        private String keyId;

        /**
         * PKCS#8 private key resource for provider=pem, for example
         * {@code file:/run/secrets/audit-private.pem}.
         */
        private Resource privateKey;

        /**
         * Public key resources keyed by key id. Include the current key and any
         * older keys that must remain verifiable.
         */
        private Map<String, Resource> publicKeys = new LinkedHashMap<>();

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public boolean isRequired() {
            return required;
        }

        public void setRequired(boolean required) {
            this.required = required;
        }

        public String getProvider() {
            return provider;
        }

        public void setProvider(String provider) {
            this.provider = provider;
        }

        public String getAlgorithm() {
            return algorithm;
        }

        public void setAlgorithm(String algorithm) {
            this.algorithm = algorithm;
        }

        public AwsKms getAwsKms() {
            return awsKms;
        }

        public void setAwsKms(AwsKms awsKms) {
            this.awsKms = awsKms;
        }

        public Env getEnv() {
            return env;
        }

        public void setEnv(Env env) {
            this.env = env;
        }

        public Keystore getKeystore() {
            return keystore;
        }

        public void setKeystore(Keystore keystore) {
            this.keystore = keystore;
        }

        public Vault getVault() {
            return vault;
        }

        public void setVault(Vault vault) {
            this.vault = vault;
        }

        public Auto getAuto() {
            return auto;
        }

        public void setAuto(Auto auto) {
            this.auto = auto;
        }

        public String getKeyId() {
            return keyId;
        }

        public void setKeyId(String keyId) {
            this.keyId = keyId;
        }

        public Resource getPrivateKey() {
            return privateKey;
        }

        public void setPrivateKey(Resource privateKey) {
            this.privateKey = privateKey;
        }

        public Map<String, Resource> getPublicKeys() {
            return publicKeys;
        }

        public void setPublicKeys(Map<String, Resource> publicKeys) {
            this.publicKeys = publicKeys == null ? new LinkedHashMap<>() : publicKeys;
        }
    }

    public static class AwsKms {

        /** AWS region. */
        private String region = "us-east-1";
        /** KMS key id or ARN. */
        private String keyId;
        /** Optional endpoint override, useful for LocalStack. */
        private String endpoint;

        public String getRegion() { return region; }
        public void setRegion(String region) { this.region = region; }
        public String getKeyId() { return keyId; }
        public void setKeyId(String keyId) { this.keyId = keyId; }
        public String getEndpoint() { return endpoint; }
        public void setEndpoint(String endpoint) { this.endpoint = endpoint; }
    }

    public static class Vault {

        /** Vault base URI. */
        private String uri = "http://127.0.0.1:8200";
        /** Vault token. Prefer environment/secret injection. */
        private String token;
        /** Transit engine mount. */
        private String mount = "transit";
        /** Transit key name. */
        private String keyName;

        public String getUri() { return uri; }
        public void setUri(String uri) { this.uri = uri; }
        public String getToken() { return token; }
        public void setToken(String token) { this.token = token; }
        public String getMount() { return mount; }
        public void setMount(String mount) { this.mount = mount; }
        public String getKeyName() { return keyName; }
        public void setKeyName(String keyName) { this.keyName = keyName; }
    }

    public static class Env {

        /** Private key PEM, usually ${AUDIT_PRIVATE_KEY}. */
        private String privateKey;
        /** Public key PEM, usually ${AUDIT_PUBLIC_KEY}. */
        private String publicKey;

        public String getPrivateKey() { return privateKey; }
        public void setPrivateKey(String privateKey) { this.privateKey = privateKey; }
        public String getPublicKey() { return publicKey; }
        public void setPublicKey(String publicKey) { this.publicKey = publicKey; }
    }

    public static class Keystore {

        /** PKCS#12/JKS keystore path. */
        private String path;
        /** Keystore type. */
        private String type = "PKCS12";
        /** Keystore password. */
        private String password;
        /** Key alias. */
        private String alias;
        /** Key password; defaults to the keystore password. */
        private String keyPassword;

        public String getPath() { return path; }
        public void setPath(String path) { this.path = path; }
        public String getType() { return type; }
        public void setType(String type) { this.type = type; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
        public String getAlias() { return alias; }
        public void setAlias(String alias) { this.alias = alias; }
        public String getKeyPassword() { return keyPassword; }
        public void setKeyPassword(String keyPassword) { this.keyPassword = keyPassword; }
    }

    public static class Auto {

        /**
         * Directory for generated audit-private.pem and audit-public.pem.
         */
        private String directory = "audit-keys";

        /**
         * RSA key size used for RSA_PSS algorithms.
         */
        private int rsaKeySize = 3072;

        public String getDirectory() {
            return directory;
        }

        public void setDirectory(String directory) {
            this.directory = directory;
        }

        public int getRsaKeySize() {
            return rsaKeySize;
        }

        public void setRsaKeySize(int rsaKeySize) {
            this.rsaKeySize = rsaKeySize;
        }
    }

    public static class Checkpoints {

        /**
         * Enables the background checkpoint scheduler. Disabled by default so
         * applications can schedule checkpoints externally.
         */
        private boolean enabled = false;
        /**
         * Delay before the first checkpoint.
         */
        private Duration initialDelay = Duration.ofMinutes(1);

        /**
         * Delay between checkpoint runs.
         */
        private Duration fixedDelay = Duration.ofHours(1);

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public Duration getInitialDelay() {
            return initialDelay;
        }

        public void setInitialDelay(Duration initialDelay) {
            this.initialDelay = initialDelay;
        }

        public Duration getFixedDelay() {
            return fixedDelay;
        }

        public void setFixedDelay(Duration fixedDelay) {
            this.fixedDelay = fixedDelay;
        }
    }

    public static class Context {

        /**
         * Trusts {@code X-Forwarded-For}/{@code X-Real-IP} only when the
         * application is behind a trusted proxy.
         */
        private boolean trustForwardedHeaders = false;

        public boolean isTrustForwardedHeaders() {
            return trustForwardedHeaders;
        }

        public void setTrustForwardedHeaders(boolean trustForwardedHeaders) {
            this.trustForwardedHeaders = trustForwardedHeaders;
        }
    }


    public static class Anchor {

        /** Enables external checkpoint anchoring. */
        private boolean enabled = false;

        /** Anchor provider: filesystem or s3. */
        private String provider = "filesystem";

        /** Filesystem directory for the development anchor. */
        private String directory = "audit-anchors";

        /** S3 Object Lock configuration. */
        private S3 s3 = new S3();

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }
        public String getProvider() {
            return provider;
        }

        public void setProvider(String provider) {
            this.provider = provider;
        }

        public String getDirectory() {
            return directory;
        }

        public void setDirectory(String directory) {
            this.directory = directory;
        }

        public S3 getS3() {
            return s3;
        }

        public void setS3(S3 s3) {
            this.s3 = s3;
        }

        public static class S3 {

            /** Bucket configured with Object Lock. */
            private String bucket;
            /** Object key prefix. */
            private String prefix = "audit-proof";
            /** Retention period in days. */
            private int retentionDays = 3650;
            /** COMPLIANCE or GOVERNANCE. */
            private String mode = "COMPLIANCE";

            public String getBucket() {
                return bucket;
            }

            public void setBucket(String bucket) {
                this.bucket = bucket;
            }

            public String getPrefix() {
                return prefix;
            }

            public void setPrefix(String prefix) {
                this.prefix = prefix;
            }

            public int getRetentionDays() {
                return retentionDays;
            }

            public void setRetentionDays(int retentionDays) {
                this.retentionDays = retentionDays;
            }

            public String getMode() {
                return mode;
            }

            public void setMode(String mode) {
                this.mode = mode;
            }
        }
    }

    public static class Annotations {

        /**
         * Enables the {@code @Audit} AOP support from the AOP module.
         */
        private boolean enabled = true;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }
    }

}
