/*
 * Copyright 2024-2026 the original author or authors (Vivek Umrao).
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package umrao.tomcat.vault;

import umrao.tomcat.vault.secret.SecretResolverRegistry;

import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

/**
 * Lightweight standalone property resolver for non-Tomcat applications
 * (such as Spring Boot, Quarkus, GlassFish, WildFly, or standalone Java applications).
 * Allows applications to decrypt {@code ENC(...)} properties and resolve cloud secret references
 * (e.g. {@code AWS_SECRET(...)}) transparently without requiring Tomcat JNDI container setup.
 *
 * @author Vivek Umrao
 */
@SuppressWarnings("unused")
public class TomcatVaultPropertyResolver {

    private final VaultCrypto crypto;
    private final SecretResolverRegistry secretRegistry;

    public TomcatVaultPropertyResolver() {
        this(new VaultCrypto(), SecretResolverRegistry.getInstance());
    }

    public TomcatVaultPropertyResolver(VaultCrypto crypto) {
        this(crypto, SecretResolverRegistry.getInstance());
    }

    public TomcatVaultPropertyResolver(VaultCrypto crypto, SecretResolverRegistry secretRegistry) {
        this.crypto = crypto != null ? crypto : new VaultCrypto();
        this.secretRegistry = secretRegistry != null ? secretRegistry : SecretResolverRegistry.getInstance();
    }

    /**
     * Resolves a single property value if encrypted or containing cloud secret references.
     *
     * @param value property value or ciphertext envelope
     * @return resolved cleartext value
     */
    public String resolveProperty(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }

        String current = value.trim();

        // 1. Cloud secret resolution
        if (secretRegistry.isResolvable(current)) {
            current = secretRegistry.resolve(current);
        } else if (secretRegistry.hasResolvable(current)) {
            current = secretRegistry.resolveEmbedded(current);
        }

        // 2. Encryption decryption
        if (crypto.isEncrypted(current)) {
            current = crypto.decrypt(current);
        } else if (crypto.hasEmbeddedEncrypted(current)) {
            current = crypto.decryptEmbedded(current);
        }

        return current;
    }

    /**
     * Resolves all encrypted properties and cloud secret references in a {@link Properties} object.
     *
     * @param properties source properties
     * @return new {@link Properties} instance with resolved values
     */
    public Properties resolveProperties(Properties properties) {
        if (properties == null) {
            return new Properties();
        }

        Properties resolved = new Properties();
        for (String name : properties.stringPropertyNames()) {
            String raw = properties.getProperty(name);
            resolved.setProperty(name, resolveProperty(raw));
        }
        return resolved;
    }

    /**
     * Resolves all encrypted entries and cloud secret references in a Map.
     *
     * @param map source map
     * @return new Map instance with resolved values
     */
    public Map<String, String> resolveMap(Map<String, String> map) {
        if (map == null) {
            return new HashMap<>();
        }

        Map<String, String> resolved = new HashMap<>(map.size());
        for (Map.Entry<String, String> entry : map.entrySet()) {
            resolved.put(entry.getKey(), resolveProperty(entry.getValue()));
        }
        return resolved;
    }
}
