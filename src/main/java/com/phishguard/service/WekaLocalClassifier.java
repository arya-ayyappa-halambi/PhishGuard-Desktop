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
 * Calibrated Local Machine Learning Threat Classifier running an in-process Weka RandomForest model.
 * Combines RandomForest probability with calibrated lexical evidence so legitimate URLs
 * consistently score low (SAFE) while genuine phishing vectors score high (SUSPICIOUS / PHISHING).
 */
public class WekaLocalClassifier implements ThreatClassifier {
    private static final Logger LOGGER = Logger.getLogger(WekaLocalClassifier.class.getName());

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
                this.datasetHeader = new Instances("PhishingInference", attributes, 1);
                this.datasetHeader.setClassIndex(this.datasetHeader.numAttributes() - 1);
                LOGGER.info("Weka RandomForest ML engine initialized successfully.");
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
                DenseInstance inst = new DenseInstance(13);
                inst.setDataset(datasetHeader);
                double[] values = features.toArray();
                for (int i = 0; i < 12; i++) {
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

        // Blend ML probability with deterministic lexical evidence for calibrated confidence
        double lexicalRisk = calculateLexicalRisk(features);
        double phishingProb = (0.60 * mlProb) + (0.40 * lexicalRisk);

        // Hard overrides only for unmistakable phishing vectors
        if (features.ipAddress > 0) {
            phishingProb = Math.max(phishingProb, 0.88);
        }
        if (features.atSymbol > 0) {
            phishingProb = Math.max(phishingProb, 0.86);
        }
        if (features.isPunycode) {
            phishingProb = Math.max(phishingProb, 0.82);
        }
        if (features.hasBrandSpoofPattern) {
            phishingProb = Math.max(phishingProb, 0.84);
        }
        if (features.hasSuspiciousTld) {
            // Suspicious TLD alone raises to SUSPICIOUS (~0.52); combined with host hyphens/subdomains -> PHISHING
            if (features.numDashInHostname >= 2 || features.subdomainLevel >= 2) {
                phishingProb = Math.max(phishingProb, 0.82);
            } else {
                phishingProb = Math.max(phishingProb, 0.52);
            }
        }

        phishingProb = Math.max(0.01, Math.min(0.99, phishingProb));

        ThreatStatus status;
        if (phishingProb >= ScanResult.PHISHING_THRESHOLD) {
            status = ThreatStatus.PHISHING;
        } else if (phishingProb >= 0.40) {
            status = ThreatStatus.SUSPICIOUS;
        } else {
            status = ThreatStatus.SAFE;
        }

        ScanResult result = new ScanResult(targetUrl, item.getSource(), "LOCAL_ML", phishingProb, status);
        result.setLexicalTelemetry(features.toString());
        result.setTopRiskIndicators(indicators);
        return result;
    }

    private double calculateLexicalRisk(UrlFeatureExtractor.LexicalFeatures f) {
        double score = 0.02;
        if (f.ipAddress > 0) score += 0.55;
        if (f.atSymbol > 0) score += 0.50;
        if (f.isPunycode) score += 0.45;
        if (f.hasBrandSpoofPattern) score += 0.40;
        if (f.hasSuspiciousTld) score += 0.30;
        if (f.subdomainLevel >= 3) score += 0.30;
        else if (f.subdomainLevel == 2) score += 0.12;
        if (f.numDashInHostname >= 3) score += 0.35;
        else if (f.numDashInHostname == 2) score += 0.22;
        if (!f.isHttps) score += 0.15;
        if (f.tildeSymbol > 0) score += 0.12;
        if (f.urlLength > 120 && f.numPercent > 4) score += 0.20;
        return Math.min(0.99, score);
    }
}
