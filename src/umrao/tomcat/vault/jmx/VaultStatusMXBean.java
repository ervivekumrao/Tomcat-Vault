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

/**
 * JMX MXBean management interface for Tomcat Vault runtime monitoring and administrative operations.
 * @author Vivek Umrao
 */
public interface VaultStatusMXBean {

    /**
     * Name of the active primary key provider.
     */
    String getActiveKeyProvider();

    /**
     * Whether strict production mode is active.
     */
    boolean isStrictMode();

    /**
     * Number of registered credential refresh listeners.
     */
    int getReloadListenerCount();

    /**
     * Version of Tomcat Vault.
     */
    String getVersion();

    /**
     * Total number of decryption operations performed.
     */
    long getDecryptionCount();

    /**
     * Total number of cryptographic key cache hits.
     */
    long getKeyCacheHits();

    /**
     * Total number of cryptographic key cache misses.
     */
    long getKeyCacheMisses();

    /**
     * Epoch timestamp (in milliseconds) of the last credential reload.
     */
    long getLastReloadTimestamp();

    /**
     * Clears all derived cryptographic key caches.
     */
    void clearKeyCache();

    /**
     * Initiates dynamic credential reload across all registered connection pools.
     *
     * @param resourceName JNDI resource name or "*" for all
     */
    void reloadCredentials(String resourceName);
}
