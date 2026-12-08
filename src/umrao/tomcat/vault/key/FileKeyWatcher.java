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

package umrao.tomcat.vault.key;

import umrao.tomcat.vault.VaultCrypto;
import umrao.tomcat.vault.logging.VaultLog;
import umrao.tomcat.vault.logging.VaultLogFactory;
import umrao.tomcat.vault.refresh.VaultCredentialReloader;

import java.io.File;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Proactive NIO filesystem watcher for external key files (e.g. Kubernetes Secret volume mounts).
 * Watches key file directory changes via {@link WatchService} and automatically invalidates
 * the cryptographic key cache and notifies {@link VaultCredentialReloader} to purge stale pool connections.
 *
 * @author Vivek Umrao
 */
public class FileKeyWatcher implements AutoCloseable {

    private static final VaultLog LOGGER = VaultLogFactory.getLog(FileKeyWatcher.class);

    private final File keyFile;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private ScheduledExecutorService executor;
    private WatchService watchService;

    public FileKeyWatcher(File keyFile) {
        if (keyFile == null) {
            throw new IllegalArgumentException("Key file cannot be null");
        }
        this.keyFile = keyFile.getAbsoluteFile();
    }

    public synchronized void start() throws IOException {
        if (running.get()) {
            return;
        }

        File parentDir = keyFile.getParentFile();
        if (parentDir == null || !parentDir.exists() || !parentDir.isDirectory()) {
            throw new IOException("Key file parent directory does not exist: " + (parentDir != null ? parentDir.getAbsolutePath() : "null"));
        }

        Path dirPath = parentDir.toPath();
        watchService = FileSystems.getDefault().newWatchService();
        dirPath.register(watchService, StandardWatchEventKinds.ENTRY_MODIFY, StandardWatchEventKinds.ENTRY_CREATE);

        running.set(true);

        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "tomcat-vault-key-watcher");
            t.setDaemon(true);
            return t;
        });

        executor.scheduleWithFixedDelay(this::pollEvents, 1, 2, TimeUnit.SECONDS);
        LOGGER.info("Started NIO FileKeyWatcher for directory: " + dirPath.toAbsolutePath());
    }

    private void pollEvents() {
        if (!running.get() || watchService == null) {
            return;
        }

        WatchKey watchKey = watchService.poll();
        if (watchKey == null) {
            return;
        }

        boolean fileChanged = false;
        for (WatchEvent<?> event : watchKey.pollEvents()) {
            WatchEvent.Kind<?> kind = event.kind();
            if (kind == StandardWatchEventKinds.OVERFLOW) {
                continue;
            }

            @SuppressWarnings("unchecked")
            WatchEvent<Path> ev = (WatchEvent<Path>) event;
            Path filename = ev.context();

            if (filename != null && (filename.toString().equals(keyFile.getName()) || keyFile.getName().equals(filename.getFileName().toString()))) {
                fileChanged = true;
            }
        }

        watchKey.reset();

        if (fileChanged) {
            LOGGER.info("Detected update on key file [" + keyFile.getAbsolutePath() + "]. Clearing key cache & reloading pools...");
            VaultCrypto.clearKeyCache();
            VaultCredentialReloader.getInstance().notifyReload("*");
        }
    }

    @Override
    public synchronized void close() {
        if (running.compareAndSet(true, false)) {
            if (watchService != null) {
                try {
                    watchService.close();
                } catch (IOException ignored) {
                }
            }
            if (executor != null) {
                executor.shutdownNow();
            }
            LOGGER.info("Stopped FileKeyWatcher for: " + keyFile.getAbsolutePath());
        }
    }

    public boolean isRunning() {
        return running.get();
    }
}
