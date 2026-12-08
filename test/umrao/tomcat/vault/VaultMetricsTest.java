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
import umrao.tomcat.vault.metrics.VaultMetrics;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.ToDoubleFunction;

import static org.junit.jupiter.api.Assertions.*;

class VaultMetricsTest {

    @BeforeEach
    @AfterEach
    void cleanup() {
        VaultCrypto.clearKeyCache();
    }

    @Test
    void testPrivateConstructor() throws Exception {
        Constructor<VaultMetrics> constructor = VaultMetrics.class.getDeclaredConstructor();
        constructor.setAccessible(true);
        VaultMetrics instance = constructor.newInstance();
        assertNotNull(instance);
    }

    @Test
    void testMetricsAccessors() {
        long decryptions = VaultMetrics.getDecryptionCount();
        long hits = VaultMetrics.getKeyCacheHits();
        long misses = VaultMetrics.getKeyCacheMisses();
        double ratio = VaultMetrics.getKeyCacheHitRatio();

        assertTrue(decryptions >= 0);
        assertTrue(hits >= 0);
        assertTrue(misses >= 0);
        assertTrue(ratio >= 0.0 && ratio <= 1.0);
    }

    @Test
    void testLastReloadTimestampMillis() {
        long timestamp = VaultMetrics.getLastReloadTimestampMillis();
        assertTrue(timestamp >= 0);
    }

    @Test
    void testKeyCacheHitRatioWhenZeroTotal() throws Exception {
        Field hitsField = VaultCrypto.class.getDeclaredField("CACHE_HITS");
        hitsField.setAccessible(true);
        AtomicLong hits = (AtomicLong) hitsField.get(null);

        Field missesField = VaultCrypto.class.getDeclaredField("CACHE_MISSES");
        missesField.setAccessible(true);
        AtomicLong misses = (AtomicLong) missesField.get(null);

        long origHits = hits.getAndSet(0);
        long origMisses = misses.getAndSet(0);
        try {
            assertEquals(1.0, VaultMetrics.getKeyCacheHitRatio());
        } finally {
            hits.set(origHits);
            misses.set(origMisses);
        }
    }

    @Test
    void testBindToMicrometerNullHandling() {
        assertFalse(VaultMetrics.bindToMicrometer(null));
    }

    @Test
    void testBindToMicrometerWithValidMockRegistry() {
        DummyMeterRegistry mockRegistry = new DummyMeterRegistry();
        assertTrue(VaultMetrics.bindToMicrometer(mockRegistry));
        assertEquals(3, mockRegistry.gaugeCallCount);
    }

    @Test
    void testBindToMicrometerWithNonMatchingRegistry() {
        Object invalidRegistry = new Object();
        assertFalse(VaultMetrics.bindToMicrometer(invalidRegistry));
    }

    @Test
    void testBindToMicrometerWithThrowingRegistry() {
        FailingMeterRegistry throwingRegistry = new FailingMeterRegistry();
        assertFalse(VaultMetrics.bindToMicrometer(throwingRegistry));
    }

    public static class DummyMeterRegistry {
        int gaugeCallCount = 0;

        @SuppressWarnings("unchecked")
        public void gauge(String name, Class<?> stateObject, ToDoubleFunction<?> valueFunction) {
            gaugeCallCount++;
            assertNotNull(name);
            assertNotNull(stateObject);
            assertNotNull(valueFunction);
            double val = ((ToDoubleFunction<Class<?>>) valueFunction).applyAsDouble(stateObject);
            assertTrue(val >= 0.0);
        }
    }

    public static class FailingMeterRegistry {
        public void gauge(String name, Class<?> stateObject, ToDoubleFunction<?> valueFunction) {
            throw new RuntimeException("Simulated Micrometer gauge failure");
        }
    }
}
