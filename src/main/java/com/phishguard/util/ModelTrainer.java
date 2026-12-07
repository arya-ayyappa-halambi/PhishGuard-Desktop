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
 * Self-healing ML model trainer that builds a balanced, realistic lexical dataset
 * and trains a Random Forest classifier serialized to models/phishing_rf.model.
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
        LOGGER.info("Generated balanced cybersecurity lexical training dataset with " + samples.length + " instances.");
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
        rf.setNumIterations(80);
        rf.setMaxDepth(12);
        rf.buildClassifier(dataset);

        SerializationHelper.write(modelFile.getAbsolutePath(), rf);
    }

    /**
     * Balanced dataset covering:
     * - Short & long legitimate URLs (search queries, GitHub paths, docs, news slugs with dashes, underscores, query params)
     * - Diverse phishing URLs (IPv4 hosts, @ authority traps, 3+ subdomains, 2+ host hyphens, hex obfuscation)
     */
    private static String[] getComprehensiveDatasetSamples() {
        return new String[]{
                // ================= LEGITIMATE SAMPLES (short, medium, and deep paths) =================
                "1,0,0,19,0,0,0,0,0,0,0,0,legitimate",  // https://google.com
                "2,1,0,22,0,0,0,0,0,0,0,0,legitimate",  // https://www.google.com
                "1,0,1,28,0,0,0,0,0,0,1,0,legitimate",  // https://google.com/search?q=cyber
                "2,1,1,52,0,0,0,0,0,0,2,0,legitimate",  // https://www.google.com/search?q=java+tutorial&hl=en
                "2,1,1,43,0,0,0,0,0,0,1,0,legitimate",  // https://www.youtube.com/watch?v=dQw4w9WgXcQ
                "1,0,1,22,0,0,0,0,0,0,0,0,legitimate",  // https://github.com/login
                "1,0,4,65,2,0,0,0,1,0,0,0,legitimate",  // https://github.com/arya/PhishGuard-Desktop/blob/main/README.md
                "2,1,4,72,3,0,0,0,0,0,1,0,legitimate",  // https://docs.github.com/en/get-started/writing-on-github?ref=nav
                "3,1,1,34,0,0,0,0,0,0,0,0,legitimate",  // https://www.bmsce.ac.in/about
                "3,1,2,48,1,0,0,0,0,0,0,0,legitimate",  // https://www.bmsce.ac.in/academics/computer-science
                "3,1,1,35,0,0,0,0,0,0,0,0,legitimate",  // https://www.ox.ac.uk/admissions
                "3,2,2,46,0,0,0,0,0,0,0,0,legitimate",  // https://en.m.wikipedia.org/wiki/Java
                "2,1,2,54,0,0,0,0,3,0,0,0,legitimate",  // https://en.wikipedia.org/wiki/Transport_Layer_Security
                "2,1,3,82,1,0,0,0,2,0,3,0,legitimate",  // https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1?keywords=laptop&sr=8-1
                "2,1,3,68,5,0,0,0,0,0,0,0,legitimate",  // https://www.apple.com/shop/buy-mac/macbook-pro/14-inch-space-black
                "2,1,4,74,4,0,0,0,0,0,1,0,legitimate",  // https://learn.microsoft.com/en-us/dotnet/csharp/tour-of-csharp?view=net-8
                "2,1,1,30,0,0,0,0,0,0,0,0,legitimate",  // https://news.ycombinator.com
                "2,1,3,45,0,0,0,0,0,0,1,0,legitimate",  // https://mail.google.com/mail/u/0/#inbox
                "2,1,1,48,0,0,0,0,0,0,2,0,legitimate",  // https://portal.azure.com/?tenant=default&view=home
                "1,0,2,58,6,0,0,0,0,0,0,0,legitimate",  // https://stackoverflow.com/questions/12345/how-to-parse-url-in-java
                "2,1,4,66,3,0,0,0,0,0,0,0,legitimate",  // https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide
                "2,1,2,42,0,0,0,0,0,0,0,0,legitimate",  // https://docs.oracle.com/javase/17/docs/api
                "2,1,3,61,4,0,0,0,0,0,0,0,legitimate",  // https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack
                "2,1,2,39,0,0,0,0,0,0,0,0,legitimate",  // https://aws.amazon.com/s3/features
                "2,1,2,47,2,0,0,0,0,0,0,0,legitimate",  // https://www.linkedin.com/in/john-doe-12345
                "2,1,4,92,0,0,0,0,0,0,1,0,legitimate",  // https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs/edit?usp=sharing
                "2,1,3,70,5,0,0,0,0,2,1,0,legitimate",  // https://www.bbc.com/news/world-us-canada-123456?q=hello%20world
                "2,1,2,52,2,0,0,0,1,0,2,0,legitimate",  // https://www.reddit.com/r/cybersecurity/comments/abc_123/?sort=top
                "1,0,3,64,4,0,0,0,0,0,0,0,legitimate",  // https://medium.com/@author/building-secure-java-apps-1234
                "2,1,1,36,1,1,0,0,0,0,0,0,legitimate",  // https://www.stack-overflow.com/home (1 hyphen in host)
                "2,1,2,56,1,1,0,0,0,0,1,0,legitimate",  // https://www.t-mobile.com/support/account?id=1
                "2,1,3,85,2,0,0,0,1,3,2,0,legitimate",  // https://www.nytimes.com/2026/11/27/tech/ai-security_update.html?smid=url-share&q=%20

                // ================= PHISHING ATTACK SAMPLES =================
                // 1. IPv4 address hosts
                "3,0,2,68,1,0,0,0,0,0,1,1,phishing",    // http://192.168.1.1/admin/login.php
                "3,0,1,55,0,0,0,0,0,0,0,1,phishing",    // http://10.0.0.1/verify.html
                "4,0,2,72,2,0,0,0,0,0,2,1,phishing",    // http://172.16.254.1/auth/session?token=1
                "3,0,3,78,0,0,0,0,0,0,1,1,phishing",    // http://192.168.0.10/banking/login.php
                "3,0,2,64,0,0,0,0,1,0,0,1,phishing",    // http://45.33.32.156/update_credentials
                "3,0,1,42,0,0,0,0,0,0,0,1,phishing",    // http://185.220.101.5/login

                // 2. @ Symbol credential traps in authority
                "3,1,2,56,1,1,1,0,0,0,0,0,phishing",    // https://google.com@evil-login.com/auth
                "4,3,3,92,3,2,1,0,1,4,2,0,phishing",    // https://paypal.com@account-verify.xyz/login
                "5,3,3,88,3,2,1,0,1,2,2,0,phishing",    // http://admin:pass@badsite.com/session
                "4,2,3,82,2,1,1,0,0,2,2,0,phishing",    // http://apple.com@icloud-verification.top/login

                // 3. Excessive subdomains (>=3) + brand spoofing / host hyphens
                "5,4,2,65,3,3,0,0,0,0,0,0,phishing",    // https://paypal.login.security.account-update.xyz/verify
                "6,5,3,95,4,4,0,0,1,0,2,0,phishing",    // https://chase.online.verify.security.alert.xyz/auth
                "5,4,2,74,3,3,0,0,0,0,1,0,phishing",    // https://appleid.apple.com.device-check.top/login
                "4,3,2,62,2,2,0,0,0,0,0,0,phishing",    // https://secure.wellsfargo.verify-login.xyz/home
                "5,4,2,76,3,3,0,0,1,0,1,0,phishing",    // https://microsoft.online.auth.service-update.cc/signin
                "4,3,1,58,2,2,0,0,0,0,0,0,phishing",    // https://login.secure.bank-verify.top/

                // 4. Multiple hyphens in hostname (>=2) + deceptive structure
                "2,0,1,64,4,3,0,0,0,0,0,0,phishing",    // https://paypal-login-security-update.com/verify
                "3,1,2,78,5,4,0,0,0,0,1,0,phishing",    // https://www.bank-of-america-verify-session.net/login
                "2,0,2,69,4,3,0,0,0,0,1,0,phishing",    // https://netflix-billing-alert-update.info/renew
                "3,1,3,84,6,5,0,0,1,0,1,0,phishing",    // https://my-metamask-wallet-recover-phrase.cc/restore
                "3,1,2,75,4,3,0,0,0,0,1,0,phishing",    // https://amazon-security-order-confirm.work/auth
                "2,0,1,58,3,2,0,0,0,0,0,0,phishing",    // https://chase-online-reactivation.biz/account
                "3,1,2,72,3,2,0,0,1,0,1,0,phishing",    // https://appleid-device-verify-portal.com/signin

                // 5. Heavy obfuscation (hex percent encoding + tilde + deep query)
                "4,3,5,118,5,3,0,0,3,8,5,0,phishing",   // https://site.xyz/login?u=%61%64%6d%69%6e&p=%31%32%33
                "5,3,4,112,4,2,0,1,1,6,4,0,phishing",   // https://portal.top/~user/verify?id=%20&token=%30
                "4,2,5,125,5,3,0,1,4,9,6,0,phishing",   // https://secure-auth.xyz/path/to/redirect?dest=%2F
                "3,1,4,105,3,2,0,0,2,6,4,0,phishing"    // https://update-client.cc/app/run.php?cmd=%78%79
        };
    }
}
