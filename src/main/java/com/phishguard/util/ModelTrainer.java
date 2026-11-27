package com.phishguard.util;

import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import weka.core.SerializationHelper;

import java.io.*;
import java.util.ArrayList;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Self-healing ML model trainer that creates an expanded baseline dataset and trains
 * a Random Forest classifier serialized to models/phishing_rf.model if not already present.
 */
public class ModelTrainer {
    private static final Logger LOGGER = Logger.getLogger(ModelTrainer.class.getName());

    public static final String DEFAULT_MODEL_PATH = "models/phishing_rf.model";
    public static final String DEFAULT_DATASET_PATH = "data/phishing_lexical.csv";

    public static ArrayList<Attribute> createFeatureSchema() {
        ArrayList<Attribute> attributes = new ArrayList<>();
        attributes.add(new Attribute("NumDots"));
        attributes.add(new Attribute("SubdomainLevel"));
        attributes.add(new Attribute("PathLevel"));
        attributes.add(new Attribute("UrlLength"));
        attributes.add(new Attribute("NumDash"));
        attributes.add(new Attribute("NumDashInHostname"));
        attributes.add(new Attribute("AtSymbol"));
        attributes.add(new Attribute("TildeSymbol"));
        attributes.add(new Attribute("NumUnderscore"));
        attributes.add(new Attribute("NumPercent"));
        attributes.add(new Attribute("NumQueryComponents"));
        attributes.add(new Attribute("IpAddress"));

        ArrayList<String> classValues = new ArrayList<>();
        classValues.add("legitimate");
        classValues.add("phishing");
        attributes.add(new Attribute("Class", classValues));

        return attributes;
    }

    public static synchronized void ensureModelExists(String modelPath, String datasetPath) {
        File modelFile = new File(modelPath);
        if (modelFile.exists() && modelFile.length() > 0) {
            return;
        }

        LOGGER.info("ML model not found. Initializing baseline training pipeline...");
        try {
            File modelDir = modelFile.getParentFile();
            if (modelDir != null && !modelDir.exists()) {
                modelDir.mkdirs();
            }

            File datasetFile = new File(datasetPath);
            File datasetDir = datasetFile.getParentFile();
            if (datasetDir != null && !datasetDir.exists()) {
                datasetDir.mkdirs();
            }

            if (!datasetFile.exists() || datasetFile.length() == 0) {
                generateBaselineDataset(datasetFile);
            }

            trainAndSaveModel(datasetFile, modelFile);
            LOGGER.info("Trained and serialized local RandomForest model at: " + modelFile.getAbsolutePath());

        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Failed to train or serialize ML model: " + e.getMessage(), e);
        }
    }

    private static void generateBaselineDataset(File csvFile) throws IOException {
        String[] samples = getComprehensiveDatasetSamples();
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(csvFile))) {
            writer.write("NumDots,SubdomainLevel,PathLevel,UrlLength,NumDash,NumDashInHostname,AtSymbol,TildeSymbol,NumUnderscore,NumPercent,NumQueryComponents,IpAddress,Class\n");
            for (String sample : samples) {
                writer.write(sample);
                writer.newLine();
            }
        }
        LOGGER.info("Generated baseline cybersecurity lexical training dataset with " + samples.length + " instances.");
    }

    private static void trainAndSaveModel(File csvFile, File modelFile) throws Exception {
        ArrayList<Attribute> attributes = createFeatureSchema();
        Instances dataset = new Instances("PhishingLexicalTelemetry", attributes, 200);
        dataset.setClassIndex(dataset.numAttributes() - 1);

        try (BufferedReader reader = new BufferedReader(new FileReader(csvFile))) {
            String line = reader.readLine(); // skip header
            while ((line = reader.readLine()) != null) {
                if (line.trim().isEmpty()) continue;
                String[] tokens = line.split(",");
                if (tokens.length == 13) {
                    DenseInstance instance = new DenseInstance(13);
                    instance.setDataset(dataset);
                    for (int i = 0; i < 12; i++) {
                        instance.setValue(i, Double.parseDouble(tokens[i]));
                    }
                    instance.setValue(12, tokens[12].trim());
                    dataset.add(instance);
                }
            }
        }

        RandomForest rf = new RandomForest();
        rf.setNumIterations(60);
        rf.setMaxDepth(12);
        rf.buildClassifier(dataset);

        SerializationHelper.write(modelFile.getAbsolutePath(), rf);
    }

    private static String[] getComprehensiveDatasetSamples() {
        return new String[]{
                // ================= LEGITIMATE DOMAIN SAMPLES =================
                "1,0,0,19,0,0,0,0,0,0,0,0,legitimate", // https://google.com
                "2,1,0,22,0,0,0,0,0,0,0,0,legitimate", // https://www.google.com
                "1,0,1,28,0,0,0,0,0,0,1,0,legitimate", // https://google.com/search?q=cyber
                "1,0,1,22,0,0,0,0,0,0,0,0,legitimate", // https://github.com/login
                "1,0,2,32,0,0,0,0,0,0,0,0,legitimate", // https://github.com/torvalds/linux
                "2,1,1,34,0,0,0,0,0,0,0,0,legitimate", // https://www.bmsce.ac.in/about
                "2,1,0,25,0,0,0,0,0,0,0,0,legitimate", // https://www.bmsce.ac.in
                "2,1,2,42,0,0,0,0,0,0,0,0,legitimate", // https://en.wikipedia.org/wiki/Phishing
                "1,0,2,36,1,0,0,0,0,0,1,0,legitimate", // https://amazon.com/dp/B08N5WRWNW
                "1,0,3,44,0,0,0,0,0,0,0,0,legitimate", // https://apple.com/iphone-15-pro/specs
                "1,0,2,35,0,0,0,0,0,0,1,0,legitimate", // https://microsoft.com/en-us/windows
                "2,1,1,30,0,0,0,0,0,0,0,0,legitimate", // https://news.ycombinator.com
                "1,0,0,15,0,0,0,0,0,0,0,0,legitimate", // https://bing.com
                "2,1,2,45,0,0,0,0,0,0,1,0,legitimate", // https://mail.google.com/mail/u/0
                "2,1,3,48,0,0,0,0,0,0,2,0,legitimate", // https://portal.azure.com/#home
                "1,0,1,25,1,0,0,0,0,0,0,0,legitimate", // https://stack-overflow.com
                "1,0,2,38,0,0,0,0,1,0,1,0,legitimate", // https://developer.mozilla.org
                "2,1,1,33,0,0,0,0,0,0,0,0,legitimate", // https://docs.oracle.com/java
                "1,0,2,40,0,0,0,0,0,0,1,0,legitimate", // https://cloudflare.com/learning/ddos
                "2,1,1,29,0,0,0,0,0,0,0,0,legitimate", // https://aws.amazon.com/s3
                "2,1,2,41,0,0,0,0,0,0,1,0,legitimate", // https://support.google.com/accounts
                "1,0,1,27,0,0,0,0,0,0,0,0,legitimate", // https://linkedin.com/feed
                "1,0,2,39,0,0,0,0,0,0,0,0,legitimate", // https://stackoverflow.com/questions
                "2,1,1,31,0,0,0,0,0,0,0,0,legitimate", // https://drive.google.com/drive
                "1,0,0,18,0,0,0,0,0,0,0,0,legitimate", // https://reddit.com

                // ================= PHISHING ATTACK SAMPLES =================
                // 1. IP address based phishing hosts
                "3,0,2,68,1,0,0,0,0,0,1,1,phishing", // http://192.168.1.1/admin/login.php
                "3,0,1,55,0,0,0,0,0,0,0,1,phishing", // http://10.0.0.1/verify.html
                "4,0,2,72,2,0,0,0,0,0,2,1,phishing", // http://172.16.254.1/auth/session?token=1
                "3,0,3,78,0,0,0,0,0,0,1,1,phishing", // http://192.168.0.10/banking/login.php
                "3,0,2,64,0,0,0,0,1,0,0,1,phishing", // http://45.33.32.156/update_credentials

                // 2. @ Symbol credential harvesting traps
                "4,3,3,92,3,2,1,0,1,4,2,0,phishing", // https://google.com@phishingsite.com
                "6,5,3,99,5,3,1,0,2,2,3,0,phishing", // http://admin:pass@badsite.com/session
                "5,3,5,105,4,2,1,0,3,5,4,0,phishing", // https://support@account-restore.xyz/login
                "4,2,3,88,2,1,1,0,0,2,2,0,phishing", // http://apple.com@icloud-verification.top

                // 3. Excessive subdomains & brand spoofing
                "5,4,4,85,4,3,0,0,2,3,4,0,phishing", // https://paypal.login.security.account-update.xyz
                "6,5,4,115,5,4,0,0,3,4,5,0,phishing", // https://chase.online.verify.security.alert.xyz
                "5,4,3,94,5,4,0,0,2,3,3,0,phishing", // https://appleid.apple.com.device-check.top
                "4,3,2,78,3,2,0,0,0,2,1,0,phishing", // https://secure.wellsfargo.verify.xyz
                "5,4,2,82,4,3,0,0,1,2,2,0,phishing", // https://microsoft.online.auth.service.cc

                // 4. Excessive hyphens in host & deceptive domain spoofing
                "4,3,3,86,4,3,0,0,2,4,2,0,phishing", // https://paypal-account-security-update.com
                "4,2,3,90,5,4,0,0,1,2,3,0,phishing", // https://bank-of-america-verify-session.net
                "3,2,2,75,4,3,0,0,0,1,1,0,phishing", // https://netflix-billing-alert-update.info
                "6,4,6,124,7,5,0,1,4,8,4,0,phishing", // https://my-metamask-wallet-recover-phrase.cc
                "4,3,4,90,5,3,0,0,2,4,3,0,phishing", // https://amazon-security-order-confirm.work

                // 5. Heavy obfuscation (hex percent encoding and deep query components)
                "4,4,5,110,6,4,0,0,3,6,5,0,phishing", // https://site.xyz/login?u=%61%64%6d%69%6e&p=123
                "5,3,4,102,4,2,0,1,1,5,4,0,phishing", // https://portal.top/~user/verify?id=%20&token=%30
                "4,2,5,120,5,3,0,0,4,7,6,0,phishing", // https://secure-auth.xyz/path/to/redirect?dest=%2F
                "3,1,4,95,3,2,0,0,2,4,4,0,phishing"  // https://update-client.cc/app/run.php?cmd=%78
        };
    }
}
