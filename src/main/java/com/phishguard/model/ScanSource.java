package com.phishguard.model;

/**
 * Origin of the scan request.
 */
public enum ScanSource {
    AUTO_CLIPBOARD("Auto-Clipboard"),
    MANUAL("Manual Single Analysis"),
    BATCH_FILE("Batch File Ingestion");

    private final String displayName;

    ScanSource(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
