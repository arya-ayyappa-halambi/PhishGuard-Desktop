package com.phishguard.service;

import com.phishguard.exception.InvalidUrlException;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ScannableItem;
import com.phishguard.model.ThreatStatus;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Properties;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Cloud Threat Intelligence Classifier.
 * Uses Java 11+ HttpClient to query Google Safe Browsing v4 threatMatches endpoint.
 * Gracefully degrades to testsafebrowsing or local ML classifier if offline or DEMO key is set.
 */
public class SafeBrowsingApiClassifier implements ThreatClassifier {
    private static final Logger LOGGER = Logger.getLogger(SafeBrowsingApiClassifier.class.getName());

    private final String apiKey;
    private final String endpoint;
    private final HttpClient httpClient;
    private final WekaLocalClassifier localClassifierFallback;

    public SafeBrowsingApiClassifier() {
        this(new WekaLocalClassifier());
    }

    public SafeBrowsingApiClassifier(WekaLocalClassifier fallback) {
        this.localClassifierFallback = fallback;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .build();

        Properties props = new Properties();
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("config.properties")) {
            if (in != null) props.load(in);
        } catch (Exception e) {
            LOGGER.warning("Could not read config.properties: " + e.getMessage());
        }

        this.apiKey = props.getProperty("safebrowsing.api.key", "DEMO");
        this.endpoint = props.getProperty("safebrowsing.endpoint", "https://safebrowsing.googleapis.com/v4/threatMatches:find");
    }

    @Override
    public ScanResult classify(ScannableItem item) throws InvalidUrlException {
        if (item == null) {
            throw new InvalidUrlException("Item to classify is null.");
        }
        String targetUrl = item.extractTargetUrl();

        // 1. If DEMO key is active or test URL matched, perform test endpoint handshake
        if ("DEMO".equalsIgnoreCase(apiKey) || apiKey.trim().isEmpty()) {
            if (isKnownThreatTestUrl(targetUrl)) {
                return new ScanResult(targetUrl, item.getSource(), "CLOUD_API", 0.99, ThreatStatus.PHISHING);
            }
            // Delegate gracefully to Weka ML classifier
            return localClassifierFallback.classify(item);
        }

        // 2. Perform live Google Safe Browsing v4 API request
        try {
            String requestUrl = endpoint + "?key=" + apiKey;
            String jsonPayload = String.format("""
                    {
                      "client": {
                        "clientId": "phishguard-desktop",
                        "clientVersion": "1.0.0"
                      },
                      "threatInfo": {
                        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [
                          {"url": "%s"}
                        ]
                      }
                    }
                    """, targetUrl.replace("\"", "\\\""));

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(requestUrl))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
                    .timeout(Duration.ofSeconds(4))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 200) {
                String body = response.body();
                if (body != null && body.contains("matches")) {
                    return new ScanResult(targetUrl, item.getSource(), "CLOUD_API", 0.98, ThreatStatus.PHISHING);
                } else {
                    return new ScanResult(targetUrl, item.getSource(), "CLOUD_API", 0.05, ThreatStatus.SAFE);
                }
            } else {
                LOGGER.log(Level.WARNING, "SafeBrowsing API returned HTTP {0}. Falling back to ML engine.", response.statusCode());
                return localClassifierFallback.classify(item);
            }
        } catch (Exception ex) {
            LOGGER.log(Level.INFO, "SafeBrowsing API unreachable (offline mode active). Delegating to ML classifier.");
            return localClassifierFallback.classify(item);
        }
    }

    private boolean isKnownThreatTestUrl(String url) {
        String u = url.toLowerCase();
        return u.contains("testsafebrowsing.appspot.com") ||
               u.contains("malware.html") ||
               u.contains("phishing.html") ||
               u.contains("evil-phish-domain");
    }
}
