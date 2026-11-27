package com.phishguard.model;

import com.phishguard.exception.InvalidUrlException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Represents an SMS, email body, or chat message submission containing embedded links.
 */
public class MessageSubmission extends ScannableItem {
    private static final Pattern URL_PATTERN = Pattern.compile("https?://\\S+", Pattern.CASE_INSENSITIVE);

    public MessageSubmission() {
        super();
    }

    public MessageSubmission(String messageBody, ScanSource source) {
        super(messageBody != null ? messageBody.trim() : "", source);
    }

    @Override
    public String extractTargetUrl() throws InvalidUrlException {
        String content = getRawContent();
        if (content == null || content.trim().isEmpty()) {
            throw new InvalidUrlException("Message submission content is empty or null.");
        }

        Matcher matcher = URL_PATTERN.matcher(content);
        if (matcher.find()) {
            String extracted = matcher.group();
            // Clean trailing punctuation commonly attached in prose
            extracted = extracted.replaceAll("[.,;!?)\\]]+$", "");
            return extracted;
        }

        // Check for domain-like strings without protocol
        Pattern domainPattern = Pattern.compile("\\b([a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}(?:/[^\\s]*)?)\\b");
        Matcher domainMatcher = domainPattern.matcher(content);
        if (domainMatcher.find()) {
            String match = domainMatcher.group(1).replaceAll("[.,;!?)\\]]+$", "");
            return "https://" + match;
        }

        throw new InvalidUrlException("No candidate URL was detected in the submitted message text.");
    }
}
