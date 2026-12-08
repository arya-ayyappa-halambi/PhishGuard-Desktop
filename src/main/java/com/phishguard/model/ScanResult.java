package com.phishguard.model;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

/**
 * Immutable forensic record of an inspected threat assessment.
 */
public class ScanResult {
    public static final double PHISHING_THRESHOLD = 0.75;
    private static int totalScansInSession = 0;

    private String scanId;
    private String url;
    private ScanSource sourceType;
    private String detectionEngine;
    private double riskScore;
    private ThreatStatus statusMark;
    private String lexicalTelemetry;
    private LocalDateTime scannedAt;
    private List<String> topRiskIndicators = new ArrayList<>();

    public ScanResult() {
        this.scanId = UUID.randomUUID().toString().substring(0, 8);
        this.scannedAt = LocalDateTime.now();
        incrementSessionScans();
    }

    public ScanResult(String url, ScanSource sourceType, String detectionEngine, double riskScore, ThreatStatus statusMark) {
        this.scanId = UUID.randomUUID().toString().substring(0, 8);
        this.url = url;
        this.sourceType = sourceType;
        this.detectionEngine = detectionEngine;
        this.riskScore = riskScore;
        this.statusMark = statusMark;
        this.lexicalTelemetry = "";
        this.scannedAt = LocalDateTime.now();
        incrementSessionScans();
    }

    public ScanResult(String scanId, String url, ScanSource sourceType, String detectionEngine,
                      double riskScore, ThreatStatus statusMark, String lexicalTelemetry, LocalDateTime scannedAt) {
        this.scanId = scanId;
        this.url = url;
        this.sourceType = sourceType;
        this.detectionEngine = detectionEngine;
        this.riskScore = riskScore;
        this.statusMark = statusMark;
        this.lexicalTelemetry = lexicalTelemetry;
        this.scannedAt = scannedAt;
        incrementSessionScans();
    }

    public static synchronized void incrementSessionScans() {
        totalScansInSession++;
    }

    public static synchronized int getTotalScansInSession() {
        return totalScansInSession;
    }

    public static synchronized void resetSessionCounter() {
        totalScansInSession = 0;
    }

    /**
     * Returns the confidence percentage FOR the assigned verdict:
     * - SAFE: (1 - riskScore) * 100 (e.g., 2.5% risk -> 97.5% Safe Confidence)
     * - SUSPICIOUS / PHISHING: riskScore * 100 (e.g., 91.6% Phishing Risk)
     */
    public double getVerdictConfidencePercent() {
        if (statusMark == ThreatStatus.SAFE) {
            return (1.0 - riskScore) * 100.0;
        }
        return riskScore * 100.0;
    }

    /**
     * Returns a human-clear explanation of what the confidence percentage represents and for how much.
     */
    public String getConfidenceMeaningLabel() {
        double riskPct = riskScore * 100.0;
        if (statusMark == ThreatStatus.SAFE) {
            return String.format("%.1f%% Safe Confidence (%.1f%% Threat Risk)", 100.0 - riskPct, riskPct);
        } else if (statusMark == ThreatStatus.SUSPICIOUS) {
            return String.format("%.1f%% Suspicious Risk (Caution Advised)", riskPct);
        } else {
            return String.format("%.1f%% Phishing Confidence (High Threat)", riskPct);
        }
    }

    public List<String> getTopRiskIndicators() {
        return Collections.unmodifiableList(topRiskIndicators);
    }

    public void setTopRiskIndicators(List<String> topRiskIndicators) {
        this.topRiskIndicators = topRiskIndicators != null ? new ArrayList<>(topRiskIndicators) : new ArrayList<>();
    }

    public void addRiskIndicator(String indicator) {
        if (indicator != null && !indicator.trim().isEmpty() && !this.topRiskIndicators.contains(indicator)) {
            this.topRiskIndicators.add(indicator);
        }
    }

    public String getScanId() {
        return scanId;
    }

    public void setScanId(String scanId) {
        this.scanId = scanId;
    }

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }

    public ScanSource getSourceType() {
        return sourceType;
    }

    public void setSourceType(ScanSource sourceType) {
        this.sourceType = sourceType;
    }

    public String getDetectionEngine() {
        return detectionEngine;
    }

    public void setDetectionEngine(String detectionEngine) {
        this.detectionEngine = detectionEngine;
    }

    public double getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(double riskScore) {
        this.riskScore = riskScore;
    }

    public ThreatStatus getStatusMark() {
        return statusMark;
    }

    public void setStatusMark(ThreatStatus statusMark) {
        this.statusMark = statusMark;
    }

    public String getLexicalTelemetry() {
        return lexicalTelemetry;
    }

    public void setLexicalTelemetry(String lexicalTelemetry) {
        this.lexicalTelemetry = lexicalTelemetry;
    }

    public LocalDateTime getScannedAt() {
        return scannedAt;
    }

    public void setScannedAt(LocalDateTime scannedAt) {
        this.scannedAt = scannedAt;
    }
}
