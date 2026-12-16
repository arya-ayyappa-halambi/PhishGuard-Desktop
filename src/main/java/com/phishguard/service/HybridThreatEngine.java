package com.phishguard.service;

import com.phishguard.dao.BlacklistDAO;
import com.phishguard.dao.ScanHistoryDAO;
import com.phishguard.exception.InvalidUrlException;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ScannableItem;
import com.phishguard.model.ThreatStatus;
import com.phishguard.util.UrlFeatureExtractor;

import java.net.URI;
import java.util.logging.Logger;

/**
 * Unified multi-tiered threat triage engine.
 * Tier 1: Local O(1) Blacklist inspection.
 * Tier 2: Cloud Threat Intelligence API lookup.
 * Tier 3: Local Weka Machine Learning Random Forest classifier.
 */
public class HybridThreatEngine implements ThreatClassifier {
    private static final Logger LOGGER = Logger.getLogger(HybridThreatEngine.class.getName());

    private final BlacklistDAO blacklistDAO;
    private final SafeBrowsingApiClassifier cloudClassifier;
    private final WekaLocalClassifier localClassifier;
    private final ScanHistoryDAO scanHistoryDAO;

    public HybridThreatEngine(BlacklistDAO blacklistDAO, ScanHistoryDAO scanHistoryDAO) {
        this.blacklistDAO = blacklistDAO;
        this.scanHistoryDAO = scanHistoryDAO;
        this.localClassifier = new WekaLocalClassifier();
        this.cloudClassifier = new SafeBrowsingApiClassifier(this.localClassifier);
    }

    @Override
    public ScanResult classify(ScannableItem item) throws InvalidUrlException {
        return classify(item, true);
    }

    public ScanResult classify(ScannableItem item, boolean persist) throws InvalidUrlException {
        if (item == null) {
            throw new InvalidUrlException("Item to inspect cannot be null.");
        }
        String targetUrl = item.extractTargetUrl();
        String host = extractHostname(targetUrl);

        // Tier 1: Real-time Domain Blacklist check
        if (blacklistDAO.isBlacklisted(host)) {
            ScanResult result = new ScanResult(targetUrl, item.getSource(), "BLACKLIST", 1.0, ThreatStatus.PHISHING);
            result.setLexicalTelemetry("Matched blocked domain in enterprise blacklist: " + host);
            result.addRiskIndicator("Domain explicitly blacklisted in enterprise security registry (" + host + ")");
            if (persist) persistResult(result);
            return result;
        }

        // Tier 2 & 3: Cloud Safe Browsing API or Local ML Fallback
        ScanResult result = cloudClassifier.classify(item);
        if (result.getLexicalTelemetry() == null || result.getLexicalTelemetry().isEmpty()) {
            UrlFeatureExtractor.LexicalFeatures feat = UrlFeatureExtractor.extract(targetUrl);
            result.setLexicalTelemetry(feat.toString());
            if (result.getTopRiskIndicators().isEmpty()) {
                result.setTopRiskIndicators(UrlFeatureExtractor.generateExplainableIndicators(targetUrl, feat));
            }
        }

        if (persist) persistResult(result);
        return result;
    }

    private void persistResult(ScanResult result) {
        try {
            if (scanHistoryDAO != null) {
                scanHistoryDAO.save(result);
            }
        } catch (Exception e) {
            LOGGER.warning("Could not persist audit record: " + e.getMessage());
        }
    }

    private String extractHostname(String url) {
        try {
            URI uri = URI.create(url);
            String h = uri.getHost();
            if (h != null) return h.toLowerCase();
        } catch (Exception ignored) {}
        String clean = url.replaceFirst("^https?://", "");
        int slash = clean.indexOf('/');
        if (slash != -1) {
            clean = clean.substring(0, slash);
        }
        int colon = clean.indexOf(':');
        if (colon != -1) {
            clean = clean.substring(0, colon);
        }
        return clean.toLowerCase();
    }

    public BlacklistDAO getBlacklistDAO() {
        return blacklistDAO;
    }

    public ScanHistoryDAO getScanHistoryDAO() {
        return scanHistoryDAO;
    }

    public WekaLocalClassifier getLocalClassifier() {
        return localClassifier;
    }
}
