package com.phishguard.model;

import com.phishguard.exception.InvalidUrlException;
import java.time.LocalDateTime;

/**
 * Abstract domain representation of an inspectable payload.
 */
public abstract class ScannableItem {
    private String rawContent;
    private ScanSource source;
    private LocalDateTime timestamp;

    public ScannableItem() {
        this.rawContent = "";
        this.source = ScanSource.MANUAL;
        this.timestamp = LocalDateTime.now();
    }

    public ScannableItem(String rawContent, ScanSource source) {
        this.rawContent = rawContent;
        this.source = source;
        this.timestamp = LocalDateTime.now();
    }

    public ScannableItem(String rawContent, ScanSource source, LocalDateTime timestamp) {
        this.rawContent = rawContent;
        this.source = source;
        this.timestamp = timestamp;
    }

    /**
     * Extracts and isolates the target URL from the content.
     *
     * @return Target URL ready for feature extraction and threat verification.
     * @throws InvalidUrlException if no candidate URL is found or malformed.
     */
    public abstract String extractTargetUrl() throws InvalidUrlException;

    /**
     * Returns a summary of metadata for logging and audits.
     */
    public String getMetadataSummary() {
        return String.format("[%s] Source: %s | Length: %d chars", 
                timestamp != null ? timestamp.toString() : "UNKNOWN",
                source != null ? source.getDisplayName() : "N/A",
                rawContent != null ? rawContent.length() : 0);
    }

    public String getRawContent() {
        return rawContent;
    }

    public void setRawContent(String rawContent) {
        this.rawContent = rawContent;
    }

    public ScanSource getSource() {
        return source;
    }

    public void setSource(ScanSource source) {
        this.source = source;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }
}
