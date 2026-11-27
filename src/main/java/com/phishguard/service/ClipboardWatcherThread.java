package com.phishguard.service;

import com.phishguard.model.MessageSubmission;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ScanSource;

import javax.swing.SwingUtilities;
import java.awt.Toolkit;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.DataFlavor;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Clean Start / Stop background clipboard auto-scanning service.
 * Runs on a dedicated daemon thread and inspects newly copied URLs every 800ms.
 * Prevents duplicates when the same URL is copied consecutively and ignores
 * non-URL text silently without annoying error dialogs.
 */
public class ClipboardWatcherThread {
    private static final Logger LOGGER = Logger.getLogger(ClipboardWatcherThread.class.getName());
    private static final Pattern URL_PATTERN = Pattern.compile("https?://\\S+", Pattern.CASE_INSENSITIVE);

    private final HybridThreatEngine engine;
    private final Consumer<ScanResult> onThreatDetected;
    private final int pollIntervalMs;

    private volatile boolean running = false;
    private Thread workerThread;
    private String lastAnalyzedUrl = "";

    public ClipboardWatcherThread(HybridThreatEngine engine, Consumer<ScanResult> onThreatDetected) {
        this(engine, onThreatDetected, 800);
    }

    public ClipboardWatcherThread(HybridThreatEngine engine, Consumer<ScanResult> onThreatDetected, int pollIntervalMs) {
        this.engine = engine;
        this.onThreatDetected = onThreatDetected;
        this.pollIntervalMs = pollIntervalMs;
    }

    /**
     * Starts background clipboard monitoring. Safe to call multiple times.
     */
    public synchronized void startMonitoring() {
        if (running) {
            return;
        }
        running = true;
        workerThread = new Thread(this::pollLoop, "PhishGuard-ClipboardMonitor");
        workerThread.setDaemon(true);
        workerThread.start();
        LOGGER.info("Live clipboard auto-scanning service started (interval: " + pollIntervalMs + "ms).");
    }

    /**
     * Stops background clipboard monitoring immediately and frees the polling thread.
     */
    public synchronized void stopMonitoring() {
        if (!running) {
            return;
        }
        running = false;
        if (workerThread != null) {
            workerThread.interrupt();
            workerThread = null;
        }
        LOGGER.info("Live clipboard auto-scanning service paused/stopped.");
    }

    /**
     * Returns true if clipboard monitoring is actively polling.
     */
    public boolean isMonitoring() {
        return running;
    }

    private void pollLoop() {
        Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();

        while (running && !Thread.currentThread().isInterrupted()) {
            try {
                if (clipboard.isDataFlavorAvailable(DataFlavor.stringFlavor)) {
                    String clipboardText = (String) clipboard.getData(DataFlavor.stringFlavor);
                    if (clipboardText != null && !clipboardText.trim().isEmpty()) {
                        String clean = clipboardText.trim();
                        Matcher matcher = URL_PATTERN.matcher(clean);
                        if (matcher.find()) {
                            String foundUrl = matcher.group().replaceAll("[.,;!?)\\]]+$", "");
                            // Deduplicate: avoid re-triaging the exact same URL repeatedly
                            if (!foundUrl.equalsIgnoreCase(lastAnalyzedUrl)) {
                                lastAnalyzedUrl = foundUrl;
                                processClipboardContent(clean);
                            }
                        }
                    }
                }
            } catch (IllegalStateException e) {
                // Clipboard momentarily locked by another process; retry next tick
            } catch (Exception ex) {
                LOGGER.log(Level.FINE, "Clipboard observation: {0}", ex.getMessage());
            }

            try {
                Thread.sleep(pollIntervalMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private void processClipboardContent(String text) {
        try {
            MessageSubmission submission = new MessageSubmission(text, ScanSource.AUTO_CLIPBOARD);
            ScanResult result = engine.classify(submission);

            if (onThreatDetected != null) {
                SwingUtilities.invokeLater(() -> onThreatDetected.accept(result));
            }
        } catch (Exception ex) {
            // Silently ignore non-compliant content to avoid disturbing user workflow
            LOGGER.log(Level.FINE, "Non-URL clipboard payload ignored: {0}", ex.getMessage());
        }
    }
}
