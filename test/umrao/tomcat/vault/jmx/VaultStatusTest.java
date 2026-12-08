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

package umrao.tomcat.vault.jmx;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import umrao.tomcat.vault.VaultConstants;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author Vivek Umrao
 */
public class VaultStatusTest {

    @BeforeEach
    @AfterEach
    void tearDown() {
        System.clearProperty(VaultConstants.SYS_PROP_STRICT);
        VaultStatus.unregisterMBean();
    }

    @Test
    @DisplayName("VaultStatus MBean operations and attributes")
    void testVaultStatus() {
        VaultStatus status = VaultStatus.getInstance();
        assertNotNull(status);

        assertEquals("2.0.0", status.getVersion());
        assertNotNull(status.getActiveKeyProvider());
        assertFalse(status.isStrictMode());
        assertTrue(status.getReloadListenerCount() >= 0);
        assertTrue(status.getDecryptionCount() >= 0);
        assertTrue(status.getKeyCacheHits() >= 0);
        assertTrue(status.getKeyCacheMisses() >= 0);

        // Operational actions
        assertDoesNotThrow(status::clearKeyCache);
        assertDoesNotThrow(() -> status.reloadCredentials("*"));

        // Register and unregister MBean
        VaultStatus.registerMBean();
        VaultStatus.unregisterMBean();
    }
}
