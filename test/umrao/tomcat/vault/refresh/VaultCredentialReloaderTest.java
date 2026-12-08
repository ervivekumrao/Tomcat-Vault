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

package umrao.tomcat.vault.refresh;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author Vivek Umrao
 */
public class VaultCredentialReloaderTest {

    @AfterEach
    void tearDown() {
        VaultCredentialReloader.getInstance().clearListeners();
    }

    @Test
    @DisplayName("VaultCredentialReloader observer registration and notifyReload dispatch")
    void testCredentialReloaderNotification() {
        VaultCredentialReloader reloader = VaultCredentialReloader.getInstance();
        AtomicBoolean listenerNotified = new AtomicBoolean(false);

        VaultCredentialReloader.CredentialChangeListener listener = resource -> {
            if ("jdbc/AppDB".equals(resource) || "*".equals(resource)) {
                listenerNotified.set(true);
            }
        };

        reloader.addListener(listener);
        assertEquals(1, reloader.getListenerCount());

        reloader.notifyReload("jdbc/AppDB");
        assertTrue(listenerNotified.get());

        reloader.removeListener(listener);
        assertEquals(0, reloader.getListenerCount());
    }

    @Test
    @DisplayName("VaultCredentialReloader registers DataSources and tracks reload timestamp")
    void testDataSourceRegistration() {
        VaultCredentialReloader reloader = VaultCredentialReloader.getInstance();
        Object fakeDataSource = new Object();

        reloader.registerDataSource("jdbc/MockDS", fakeDataSource);
        assertTrue(reloader.getRegisteredDataSourceCount() >= 1);

        reloader.notifyReload("*");
        assertTrue(reloader.getLastReloadTimestampMillis() > 0);

        reloader.unregisterDataSource("jdbc/MockDS");
        assertNotNull(reloader);
    }
}
