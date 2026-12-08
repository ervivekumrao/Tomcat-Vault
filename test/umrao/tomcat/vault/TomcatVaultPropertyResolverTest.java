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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import umrao.tomcat.vault.secret.SecretResolverRegistry;

import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TomcatVaultPropertyResolverTest {

    @BeforeEach
    @AfterEach
    void cleanup() {
        System.clearProperty("aws.secret.embedded.pass");
        VaultCrypto.clearKeyCache();
        SecretResolverRegistry.getInstance().resetDefaultResolvers();
    }

    @Test
    void testConstructorsAndNullEdgeCases() {
        TomcatVaultPropertyResolver defaultResolver = new TomcatVaultPropertyResolver();
        assertNotNull(defaultResolver);

        VaultCrypto crypto = new VaultCrypto("TestMasterKey456");
        TomcatVaultPropertyResolver cryptoResolver = new TomcatVaultPropertyResolver(crypto);
        assertNotNull(cryptoResolver);

        TomcatVaultPropertyResolver nullResolver = new TomcatVaultPropertyResolver(null, null);
        assertNotNull(nullResolver);

        assertNull(defaultResolver.resolveProperty(null));
        assertEquals("", defaultResolver.resolveProperty(""));

        assertTrue(defaultResolver.resolveProperties(null).isEmpty());
        assertTrue(defaultResolver.resolveMap(null).isEmpty());
    }

    @Test
    void testResolvePropertiesAndMap() {
        VaultCrypto crypto = new VaultCrypto("TestMasterKey456");
        TomcatVaultPropertyResolver resolver = new TomcatVaultPropertyResolver(crypto);

        String encPassword = crypto.encrypt("MyDbPass");

        Properties props = new Properties();
        props.setProperty("db.user", "appuser");
        props.setProperty("db.password", encPassword);
        props.setProperty("plain.prop", "hello");

        Properties resolvedProps = resolver.resolveProperties(props);
        assertEquals("appuser", resolvedProps.getProperty("db.user"));
        assertEquals("MyDbPass", resolvedProps.getProperty("db.password"));
        assertEquals("hello", resolvedProps.getProperty("plain.prop"));

        Map<String, String> map = new HashMap<>();
        map.put("password", encPassword);

        Map<String, String> resolvedMap = resolver.resolveMap(map);
        assertEquals("MyDbPass", resolvedMap.get("password"));
    }

    @Test
    void testEmbeddedSecretAndEncryptedResolution() {
        VaultCrypto crypto = new VaultCrypto("EmbeddedMasterKey789");
        TomcatVaultPropertyResolver resolver = new TomcatVaultPropertyResolver(crypto);

        String encPassword = crypto.encrypt("SecretValue123");
        String embeddedEnc = "jdbc:postgresql://user:" + encPassword + "@localhost:5432/db";

        assertEquals("jdbc:postgresql://user:SecretValue123@localhost:5432/db", resolver.resolveProperty(embeddedEnc));

        System.setProperty("aws.secret.embedded.pass", "CloudPass999");
        try {
            String embeddedCloud = "jdbc:mysql://user:AWS_SECRET(embedded/pass)@localhost:3306/db";
            assertEquals("jdbc:mysql://user:CloudPass999@localhost:3306/db", resolver.resolveProperty(embeddedCloud));
        } finally {
            System.clearProperty("aws.secret.embedded.pass");
        }
    }
}
