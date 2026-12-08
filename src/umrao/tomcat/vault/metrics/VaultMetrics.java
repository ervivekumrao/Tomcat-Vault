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

package umrao.tomcat.vault.metrics;

import umrao.tomcat.vault.VaultCrypto;
import umrao.tomcat.vault.refresh.VaultCredentialReloader;

import java.lang.reflect.Method;

/**
 * Enterprise metrics provider for Prometheus, Micrometer, and operational telemetry tools.
 * Exposes core cryptographic counters, cache performance, and credential reload timestamps.
 * Provides optional reflection-based binding to Micrometer {@code MeterRegistry} when present on classpath.
 *
 * @author Vivek Umrao
 */
@SuppressWarnings("unused")
public final class VaultMetrics {

    private VaultMetrics() {
        // Prevent instantiation
    }

    public static long getDecryptionCount() {
        return VaultCrypto.getDecryptionCount();
    }

    public static long getKeyCacheHits() {
        return VaultCrypto.getCacheHits();
    }

    public static long getKeyCacheMisses() {
        return VaultCrypto.getCacheMisses();
    }

    public static double getKeyCacheHitRatio() {
        long hits = getKeyCacheHits();
        long total = hits + getKeyCacheMisses();
        return total == 0 ? 1.0 : (double) hits / total;
    }

    public static long getLastReloadTimestampMillis() {
        return VaultCredentialReloader.getInstance().getLastReloadTimestampMillis();
    }

    /**
     * Binds Tomcat Vault metrics to a Micrometer {@code MeterRegistry} dynamically if available on classpath.
     *
     * @param meterRegistry object instance of {@code io.micrometer.core.instrument.MeterRegistry}
     * @return true if successfully bound
     */
    public static boolean bindToMicrometer(Object meterRegistry) {
        if (meterRegistry == null) {
            return false;
        }

        try {
            Class<?> registryClass = meterRegistry.getClass();
            Method gaugeMethod = findGaugeMethod(registryClass);
            if (gaugeMethod != null) {
                gaugeMethod.invoke(meterRegistry, "tomcat.vault.decryptions.total", VaultMetrics.class, (java.util.function.ToDoubleFunction<Class<?>>) c -> VaultMetrics.getDecryptionCount());
                gaugeMethod.invoke(meterRegistry, "tomcat.vault.key.cache.hits", VaultMetrics.class, (java.util.function.ToDoubleFunction<Class<?>>) c -> VaultMetrics.getKeyCacheHits());
                gaugeMethod.invoke(meterRegistry, "tomcat.vault.key.cache.misses", VaultMetrics.class, (java.util.function.ToDoubleFunction<Class<?>>) c -> VaultMetrics.getKeyCacheMisses());
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static Method findGaugeMethod(Class<?> registryClass) {
        for (Method m : registryClass.getMethods()) {
            if ("gauge".equals(m.getName()) && m.getParameterCount() == 3) {
                return m;
            }
        }
        return null;
    }
}
