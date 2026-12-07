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
 * Self-healing ML model trainer that builds the baseline 22-feature schema
 * and trains a Random Forest classifier serialized to models/phishing_rf.model
 * on first launch if no pre-trained or overnight model exists.
 */
public class ModelTrainer {
    private static final Logger LOGGER = Logger.getLogger(ModelTrainer.class.getName());

    public static final String DEFAULT_MODEL_PATH = "models/phishing_rf.model";
    public static final String DEFAULT_DATASET_PATH = "data/phishing_lexical.csv";

    public static ArrayList<Attribute> createFeatureSchema() {
        ArrayList<Attribute> attributes = new ArrayList<>();
        // Core 12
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

        // Extended 10
        attributes.add(new Attribute("HostnameLength"));
        attributes.add(new Attribute("HostnameEntropy"));
        attributes.add(new Attribute("DigitRatioInHost"));
        attributes.add(new Attribute("IsHttps"));
        attributes.add(new Attribute("SuspiciousTld"));
        attributes.add(new Attribute("IsPunycode"));
        attributes.add(new Attribute("BrandSpoofInHost"));
        attributes.add(new Attribute("SensitivePathTokens"));
        attributes.add(new Attribute("DoubleSlashInPath"));
        attributes.add(new Attribute("PathToUrlRatio"));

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

        LOGGER.info("ML model not found. Initializing baseline 22-feature training pipeline...");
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

            trainBaselineFromUrls(datasetFile, modelFile);
            LOGGER.info("Trained and serialized local RandomForest model at: " + modelFile.getAbsolutePath());

        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Failed to train or serialize ML model: " + e.getMessage(), e);
        }
    }

    private static void trainBaselineFromUrls(File csvFile, File modelFile) throws Exception {
        ArrayList<Attribute> attributes = createFeatureSchema();
        Instances dataset = new Instances("PhishingLexicalTelemetry22", attributes, 100);
        dataset.setClassIndex(dataset.numAttributes() - 1);

        String[][] labeledUrls = getBaselineLabeledUrls();
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(csvFile))) {
            writer.write("NumDots,SubdomainLevel,PathLevel,UrlLength,NumDash,NumDashInHostname,AtSymbol,TildeSymbol,NumUnderscore,NumPercent,NumQueryComponents,IpAddress,HostnameLength,HostnameEntropy,DigitRatioInHost,IsHttps,SuspiciousTld,IsPunycode,BrandSpoofInHost,SensitivePathTokens,DoubleSlashInPath,PathToUrlRatio,Class\n");

            for (String[] entry : labeledUrls) {
                String url = entry[0];
                String label = entry[1];
                UrlFeatureExtractor.LexicalFeatures f = UrlFeatureExtractor.extract(url);
                double[] vals = f.toModelArray();

                DenseInstance inst = new DenseInstance(23);
                inst.setDataset(dataset);
                StringBuilder row = new StringBuilder();
                for (int i = 0; i < 22; i++) {
                    inst.setValue(i, vals[i]);
                    row.append(vals[i]).append(",");
                }
                inst.setValue(22, label);
                row.append(label);
                dataset.add(inst);

                writer.write(row.toString());
                writer.newLine();
            }
        }

        RandomForest rf = new RandomForest();
        rf.setNumIterations(80);
        rf.setMaxDepth(12);
        rf.buildClassifier(dataset);

        SerializationHelper.write(modelFile.getAbsolutePath(), rf);
    }

    private static String[][] getBaselineLabeledUrls() {
        return new String[][]{
                // Legitimate
                {"https://google.com", "legitimate"},
                {"https://www.google.com/search?q=java+swing+tutorial&hl=en", "legitimate"},
                {"https://www.youtube.com/watch?v=e6d5SoPpR_8", "legitimate"},
                {"https://github.com/login", "legitimate"},
                {"https://github.com/arya-ayyappa-halambi/PhishGuard-Desktop/blob/main/README.md", "legitimate"},
                {"https://docs.github.com/en/get-started/writing-on-github?ref=nav", "legitimate"},
                {"https://www.bmsce.ac.in/about", "legitimate"},
                {"https://www.bmsce.ac.in/academics/computer-science", "legitimate"},
                {"https://www.ox.ac.uk/admissions", "legitimate"},
                {"https://en.wikipedia.org/wiki/Transport_Layer_Security", "legitimate"},
                {"https://en.m.wikipedia.org/wiki/Java", "legitimate"},
                {"https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1?keywords=laptop&sr=8-1", "legitimate"},
                {"https://www.apple.com/shop/buy-mac/macbook-pro/14-inch-space-black", "legitimate"},
                {"https://learn.microsoft.com/en-us/dotnet/csharp/tour-of-csharp?view=net-8", "legitimate"},
                {"https://news.ycombinator.com", "legitimate"},
                {"https://mail.google.com/mail/u/0/#inbox", "legitimate"},
                {"https://portal.azure.com/?tenant=default&view=home", "legitimate"},
                {"https://stackoverflow.com/questions/12345/how-to-parse-url-in-java", "legitimate"},
                {"https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide", "legitimate"},
                {"https://docs.oracle.com/javase/17/docs/api", "legitimate"},
                {"https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack", "legitimate"},
                {"https://aws.amazon.com/s3/features", "legitimate"},
                {"https://www.linkedin.com/in/john-doe-12345", "legitimate"},
                {"https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs/edit?usp=sharing", "legitimate"},
                {"https://www.bbc.com/news/world-us-canada-123456?q=hello%20world", "legitimate"},
                {"https://www.reddit.com/r/cybersecurity/comments/abc_123/?sort=top", "legitimate"},
                {"https://medium.com/@author/building-secure-java-apps-1234", "legitimate"},
                {"https://www.t-mobile.com/support/account?id=1", "legitimate"},

                // Phishing
                {"http://192.168.1.1/admin/login.php", "phishing"},
                {"http://10.0.0.1/verify.html", "phishing"},
                {"http://172.16.254.1/auth/session?token=1", "phishing"},
                {"http://192.168.0.10/banking/login.php?user=admin@bank.com", "phishing"},
                {"http://45.33.32.156/update_credentials", "phishing"},
                {"https://google.com@evil-login.com/auth", "phishing"},
                {"https://paypal.com@account-verify.xyz/login", "phishing"},
                {"http://admin:pass@badsite.com/session", "phishing"},
                {"http://apple.com@icloud-verification.top/login", "phishing"},
                {"https://paypal.login.security.account-update.xyz/verify", "phishing"},
                {"https://chase.online.verify.security.alert.xyz/auth", "phishing"},
                {"https://appleid.apple.com.device-check.top/login", "phishing"},
                {"https://secure.wellsfargo.verify-login.xyz/home", "phishing"},
                {"https://microsoft.online.auth.service-update.cc/signin", "phishing"},
                {"https://login.secure.bank-verify.top/", "phishing"},
                {"https://paypal-login-security-update.com/verify", "phishing"},
                {"https://www.bank-of-america-verify-session.net/login", "phishing"},
                {"https://netflix-billing-alert-update.info/renew", "phishing"},
                {"https://my-metamask-wallet-recover-phrase.cc/restore", "phishing"},
                {"https://amazon-security-order-confirm.work/auth", "phishing"},
                {"https://chase-online-reactivation.biz/account", "phishing"},
                {"https://appleid-device-verify-portal.com/signin", "phishing"},
                {"https://site.xyz/login?u=%61%64%6d%69%6e&p=%31%32%33", "phishing"},
                {"https://portal.top/~user/verify?id=%20&token=%30", "phishing"},
                {"https://secure-auth.xyz/path/to/redirect?dest=%2F", "phishing"},
                {"https://update-client.cc/app/run.php?cmd=%78%79", "phishing"}
        };
    }
}
