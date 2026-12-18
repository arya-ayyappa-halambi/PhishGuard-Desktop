package com.phishguard.service;

import com.phishguard.exception.InvalidUrlException;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ScannableItem;
import com.phishguard.model.ThreatStatus;
import com.phishguard.util.ModelTrainer;
import com.phishguard.util.UrlFeatureExtractor;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import weka.core.SerializationHelper;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Calibrated Local Machine Learning Threat Classifier running an in-process 22-feature Weka RandomForest model.
 */
public class WekaLocalClassifier implements ThreatClassifier {
    private static final Logger LOGGER = Logger.getLogger(WekaLocalClassifier.class.getName());

    private static final java.util.Set<String> TRUSTED_CANONICAL_DOMAINS = java.util.Set.of(
            "google.com", "youtube.com", "github.com", "wikipedia.org", "facebook.com",
            "apple.com", "microsoft.com", "amazon.com", "linkedin.com", "reddit.com",
            "stackoverflow.com", "duckduckgo.com", "oracle.com", "mozilla.org",
            "cloudflare.com", "bmsce.ac.in", "ox.ac.uk", "mit.edu", "stanford.edu"
    );

    private final String modelPath;
    private final String datasetPath;
    private RandomForest classifier;
    private Instances datasetHeader;

    public WekaLocalClassifier() {
        this(ModelTrainer.DEFAULT_MODEL_PATH, ModelTrainer.DEFAULT_DATASET_PATH);
    }

    public WekaLocalClassifier(String modelPath, String datasetPath) {
        this.modelPath = modelPath;
        this.datasetPath = datasetPath;
        initClassifier();
    }

    private synchronized void initClassifier() {
        try {
            ModelTrainer.ensureModelExists(modelPath, datasetPath);
            File file = new File(modelPath);
            if (file.exists()) {
                this.classifier = (RandomForest) SerializationHelper.read(modelPath);
                ArrayList<Attribute> attributes = ModelTrainer.createFeatureSchema();
                this.datasetHeader = new Instances("PhishingInference22", attributes, 1);
                this.datasetHeader.setClassIndex(this.datasetHeader.numAttributes() - 1);
                LOGGER.info("Weka RandomForest ML engine (22 features) initialized successfully.");
            }
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Failed to load Weka model; fallback heuristic will be used: {0}", e.getMessage());
        }
    }

    @Override
    public ScanResult classify(ScannableItem item) throws InvalidUrlException {
        if (item == null) {
            throw new InvalidUrlException("Scannable item is null.");
        }
        String targetUrl = item.extractTargetUrl();
        UrlFeatureExtractor.LexicalFeatures features = UrlFeatureExtractor.extract(targetUrl);
        List<String> indicators = UrlFeatureExtractor.generateExplainableIndicators(targetUrl, features);

        double mlProb = 0.0;
        if (classifier != null && datasetHeader != null) {
            try {
                double[] values = features.toModelArray();
                DenseInstance inst = new DenseInstance(values.length + 1);
                inst.setDataset(datasetHeader);
                for (int i = 0; i < values.length; i++) {
                    inst.setValue(i, values[i]);
                }
                double[] distribution = classifier.distributionForInstance(inst);
                if (distribution.length > 1) {
                    mlProb = distribution[1];
                }
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Weka inference error, using lexical rule assessment: {0}", e.getMessage());
                mlProb = calculateLexicalRisk(features);
            }
        } else {
            mlProb = calculateLexicalRisk(features);
        }

        double lexicalRisk = calculateLexicalRisk(features);
        // Stricter blend giving higher sensitivity to ML and lexical anomalies
        double phishingProb = (0.55 * mlProb) + (0.45 * lexicalRisk);

        if (features.ipAddress > 0) {
            phishingProb = Math.max(phishingProb, 0.92);
        }
        if (features.atSymbol > 0) {
            phishingProb = Math.max(phishingProb, 0.90);
        }
        if (features.isPunycode) {
            phishingProb = Math.max(phishingProb, 0.88);
        }
        if (features.hasBrandSpoofPattern) {
            phishingProb = Math.max(phishingProb, 0.90);
        }
        if (features.hasRiskyHostKeyword) {
            phishingProb = Math.max(phishingProb, features.digitRatioInHost > 0 ? 0.68 : 0.56);
        }
        if (features.hasSuspiciousTld) {
            if (features.numDashInHostname >= 2 || features.subdomainLevel >= 2) {
                phishingProb = Math.max(phishingProb, 0.86);
            } else {
                phishingProb = Math.max(phishingProb, 0.62);
            }
        }

        phishingProb = Math.max(0.01, Math.min(0.99, phishingProb));

        // Canonical trusted domains without credential/obfuscation traps consistently score 96%+ Safe
        if (features.ipAddress == 0 && features.atSymbol == 0 && !features.isPunycode
                && !features.hasBrandSpoofPattern && !features.hasRiskyHostKeyword
                && isTrustedCanonicalHost(features.hostName)) {
            phishingProb = Math.min(phishingProb, 0.035);
        }

        ThreatStatus status;
        if (phishingProb >= ScanResult.PHISHING_THRESHOLD) {
            status = ThreatStatus.PHISHING;
        } else if (phishingProb >= 0.40) {
            status = ThreatStatus.SUSPICIOUS;
        } else {
            status = ThreatStatus.SAFE;
        }

        // Ensure Security Findings always align with the final verdict (never show "clean" messages for SUSPICIOUS/PHISHING)
        if (status != ThreatStatus.SAFE) {
            indicators.removeIf(s -> s.startsWith("Verified HTTPS protocol") || s.startsWith("No deceptive lexical"));
            if (mlProb >= 0.45) {
                indicators.add(String.format("ML RandomForest detected phishing-like structural pattern (%.1f%% ML score)", mlProb * 100.0));
            }
            if (features.numDashInHostname == 1) {
                indicators.add("Hyphenated untrusted hostname (" + features.hostName + ")");
            }
            if (features.hostnameEntropy >= 3.4 && features.hostnameEntropy <= 3.8) {
                indicators.add(String.format("Elevated hostname character entropy (%.2f)", features.hostnameEntropy));
            }
            if (indicators.isEmpty()) {
                indicators.add("Unverified domain flagged by combined ML and lexical risk scoring");
            }
        }

        ScanResult result = new ScanResult(targetUrl, item.getSource(), "LOCAL_ML", phishingProb, status);
        result.setLexicalTelemetry(features.toString());
        result.setTopRiskIndicators(indicators);
        return result;
    }

    private boolean isTrustedCanonicalHost(String host) {
        if (host == null || host.isEmpty()) return false;
        for (String dom : TRUSTED_CANONICAL_DOMAINS) {
            if (host.equals(dom) || host.endsWith("." + dom)) {
                return true;
            }
        }
        return false;
    }

    private double calculateLexicalRisk(UrlFeatureExtractor.LexicalFeatures f) {
        double score = 0.02;
        if (f.ipAddress > 0) score += 0.55;
        if (f.atSymbol > 0) score += 0.50;
        if (f.isPunycode) score += 0.45;
        if (f.hasBrandSpoofPattern) score += 0.45;
        if (f.hasRiskyHostKeyword) score += 0.35;
        if (f.hasSuspiciousTld) score += 0.35;
        if (f.subdomainLevel >= 3) score += 0.35;
        else if (f.subdomainLevel == 2) score += 0.15;
        if (f.numDashInHostname >= 3) score += 0.38;
        else if (f.numDashInHostname == 2) score += 0.25;
        if (f.digitRatioInHost >= 0.15) score += 0.15;
        if (!f.isHttps) score += 0.20;
        if (f.tildeSymbol > 0) score += 0.15;
        if (f.urlLength > 120 && f.numPercent > 4) score += 0.22;
        return Math.min(0.99, score);
    }
}
