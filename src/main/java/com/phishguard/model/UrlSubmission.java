package com.phishguard.model;

import com.phishguard.exception.InvalidUrlException;

/**
 * Represents a direct web URL input submission.
 */
public class UrlSubmission extends ScannableItem {

    public UrlSubmission() {
        super();
    }

    public UrlSubmission(String url, ScanSource source) {
        super(url != null ? url.trim() : "", source);
    }

    @Override
    public String extractTargetUrl() throws InvalidUrlException {
        String content = getRawContent();
        if (content == null || content.trim().isEmpty()) {
            throw new InvalidUrlException("URL submission content is empty or null.");
        }
        String trimmed = content.trim();
        if (!trimmed.matches("^https?://.*") && !trimmed.matches("^[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}(/.*)?$")) {
            throw new InvalidUrlException("Input does not conform to a valid URL format: " + trimmed);
        }
        if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
            trimmed = "https://" + trimmed;
        }
        return trimmed;
    }
}
