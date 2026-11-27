package com.phishguard.model;

/**
 * Verdict classification for an inspected URL or payload.
 * Clean professional labels with zero unicode emojis.
 */
public enum ThreatStatus {
    SAFE("SAFE", "#1B5E20"),
    SUSPICIOUS("SUSPICIOUS", "#E65100"),
    PHISHING("PHISHING", "#B71C1C");

    private final String label;
    private final String hexColor;

    ThreatStatus(String label, String hexColor) {
        this.label = label;
        this.hexColor = hexColor;
    }

    public String getLabel() {
        return label;
    }

    public String getHexColor() {
        return hexColor;
    }

    @Override
    public String toString() {
        return label;
    }
}
