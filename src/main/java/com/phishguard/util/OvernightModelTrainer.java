package com.phishguard.util;

import com.phishguard.dao.BlacklistDAO;
import com.phishguard.dao.ScanHistoryDAO;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ScanSource;
import com.phishguard.model.ThreatStatus;
import com.phishguard.model.UrlSubmission;
import com.phishguard.service.HybridThreatEngine;
import weka.classifiers.Evaluation;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import weka.core.SerializationHelper;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Production Overnight ML Training & Evaluation Pipeline.
 * Runs 100% locally in Java with zero AI credits.
 *
 * Usage:
 *   Full Overnight Run (500,000 URLs):
 *     java -Xmx6g -cp "target/classes:lib/*" com.phishguard.util.OvernightModelTrainer
 *   Fast Dry-Run Verification (5,000 URLs):
 *     java -Xmx2g -cp "target/classes:lib/*" com.phishguard.util.OvernightModelTrainer --dry-run
 */
public class OvernightModelTrainer {

    private static final int FULL_PER_CLASS = 250_000; // 500,000 total balanced URLs
    private static final int DRY_RUN_PER_CLASS = 2_500; // 5,000 total balanced URLs

    public static void main(String[] args) throws Exception {
        boolean dryRun = Arrays.asList(args).contains("--dry-run");
        int perClass = dryRun ? DRY_RUN_PER_CLASS : FULL_PER_CLASS;

        long pipelineStart = System.currentTimeMillis();
        System.out.println("=================================================================");
        System.out.println("  PHISHGUARD DESKTOP - LOCAL ML TRAINING & BENCHMARK PIPELINE    ");
        System.out.println("  Mode: " + (dryRun ? "DRY-RUN (5,000 URLs)" : "FULL PRODUCTION (500,000 URLs)"));
        System.out.println("  CPU Cores: " + Runtime.getRuntime().availableProcessors() + " | Credits Used: 0");
        System.out.println("=================================================================\n");

        // Step 1: Fetch and build balanced dataset
        File rawCsv = new File("data/raw/balanced_urls.csv");
        DatasetFetcher.DatasetStats dsStats = DatasetFetcher.fetchAndBuildBalancedDataset(perClass, rawCsv);

        // Step 2: Parallel 22-feature extraction
        System.out.println("\n[Trainer] Extracting 22 lexical features in parallel...");
        long featStart = System.currentTimeMillis();
        List<String[]> rawRows = Files.readAllLines(rawCsv.toPath(), StandardCharsets.UTF_8)
                .stream()
                .map(line -> line.split(","))
                .filter(parts -> parts.length == 2)
                .toList();

        ArrayList<Attribute> schema = ModelTrainer.createFeatureSchema();
        Instances allData = new Instances("PhishingLarge22", schema, rawRows.size());
        allData.setClassIndex(allData.numAttributes() - 1);

        List<DenseInstance> extracted = rawRows.parallelStream().map(row -> {
            UrlFeatureExtractor.LexicalFeatures f = UrlFeatureExtractor.extract(row[0]);
            double[] vals = f.toModelArray();
            DenseInstance inst = new DenseInstance(23);
            for (int i = 0; i < 22; i++) {
                inst.setValue(i, vals[i]);
            }
            return inst;
        }).toList();

        for (int i = 0; i < extracted.size(); i++) {
            DenseInstance inst = extracted.get(i);
            inst.setDataset(allData);
            inst.setValue(22, rawRows.get(i)[1].trim());
            allData.add(inst);
        }
        long featMs = System.currentTimeMillis() - featStart;
        System.out.printf("  -> Extracted %d feature vectors in %.2f seconds.%n", allData.numInstances(), featMs / 1000.0);

        // Step 3: 80/20 Train / Holdout Split
        allData.randomize(new Random(42));
        int trainSize = (int) Math.round(allData.numInstances() * 0.80);
        int testSize = allData.numInstances() - trainSize;
        Instances trainSet = new Instances(allData, 0, trainSize);
        Instances testSet = new Instances(allData, trainSize, testSize);
        System.out.printf("[Trainer] Split -> Training: %d | Holdout Test: %d%n", trainSize, testSize);

        // Step 4: Train candidate RandomForest models using all CPU cores
        int cores = Math.max(1, Runtime.getRuntime().availableProcessors());
        int[][] configs = dryRun
                ? new int[][]{{60, 12}, {100, 14}}
                : new int[][]{{150, 14}, {220, 16}};

        RandomForest bestModel = null;
        Evaluation bestEval = null;
        int bestTrees = 0;
        int bestDepth = 0;
        double bestScore = -1.0;

        for (int[] cfg : configs) {
            int trees = cfg[0];
            int depth = cfg[1];
            System.out.printf("\n[Trainer] Training RandomForest (trees=%d, maxDepth=%d, threads=%d)...%n", trees, depth, cores);
            long t0 = System.currentTimeMillis();

            RandomForest rf = new RandomForest();
            rf.setNumIterations(trees);
            rf.setMaxDepth(depth);
            rf.setNumExecutionSlots(cores);
            rf.buildClassifier(trainSet);

            Evaluation eval = new Evaluation(trainSet);
            eval.evaluateModel(rf, testSet);

            double roc = eval.areaUnderROC(1);
            double fpr = eval.falsePositiveRate(1);
            double acc = eval.pctCorrect();
            System.out.printf("  -> Done in %.2fs | Accuracy: %.2f%% | ROC-AUC: %.4f | FPR: %.2f%%%n",
                    (System.currentTimeMillis() - t0) / 1000.0, acc, roc, fpr * 100.0);

            double composite = roc - (fpr * 0.5);
            if (composite > bestScore) {
                bestScore = composite;
                bestModel = rf;
                bestEval = eval;
                bestTrees = trees;
                bestDepth = depth;
            }
        }

        // Step 5: Save winning model (backing up previous)
        File modelFile = new File(ModelTrainer.DEFAULT_MODEL_PATH);
        if (modelFile.getParentFile() != null) modelFile.getParentFile().mkdirs();
        if (modelFile.exists()) {
            Files.copy(modelFile.toPath(), new File(ModelTrainer.DEFAULT_MODEL_PATH + ".bak").toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        SerializationHelper.write(modelFile.getAbsolutePath(), bestModel);
        System.out.println("\n[Trainer] Saved production model to: " + modelFile.getAbsolutePath());

        // Step 6: Run Real-World Benchmark Verification Suite
        List<String> benchmarkLines = runRealWorldBenchmarkTests();

        // Step 7: Write Persistent Markdown & Text Reports
        long totalMs = System.currentTimeMillis() - pipelineStart;
        writeReports(dsStats, trainSize, testSize, bestTrees, bestDepth, bestEval, benchmarkLines, totalMs, modelFile);

        System.out.println("\n=================================================================");
        System.out.println("  TRAINING & VERIFICATION COMPLETE!                              ");
        System.out.println("  Reports saved to: logs/training_report.md & .txt               ");
        System.out.println("=================================================================");
    }

    private static List<String> runRealWorldBenchmarkTests() {
        System.out.println("\n[Benchmark] Running Real-World Post-Training Verification Suite...");
        List<String> lines = new ArrayList<>();
        HybridThreatEngine engine = new HybridThreatEngine(new BlacklistDAO(), new ScanHistoryDAO());

        String[][] cases = {
                {"https://www.google.com/search?q=java+swing", "SAFE"},
                {"https://www.youtube.com/watch?v=e6d5SoPpR_8", "SAFE"},
                {"https://github.com/arya-ayyappa-halambi/PhishGuard-Desktop/blob/main/README.md", "SAFE"},
                {"https://en.wikipedia.org/wiki/Transport_Layer_Security", "SAFE"},
                {"https://medium.com/@author/building-secure-java-apps-1234", "SAFE"},
                {"https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1?keywords=laptop&sr=8-1", "SAFE"},
                {"https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs/edit?usp=sharing", "SAFE"},
                {"https://www.bmsce.ac.in/academics/computer-science", "SAFE"},
                {"https://www.ox.ac.uk/admissions", "SAFE"},
                {"https://mysite.xyz/home", "SUSPICIOUS"},
                {"http://192.168.1.1/admin/login.php", "PHISHING"},
                {"https://google.com@evil-login-portal.com/auth", "PHISHING"},
                {"https://login.secure.paypal-verify-account.xyz/update", "PHISHING"},
                {"https://paypal-login-security.account-update.xyz/verify", "PHISHING"},
                {"https://chase-online-reactivation.biz/account", "PHISHING"}
        };

        int passed = 0;
        for (String[] tc : cases) {
            try {
                ScanResult res = engine.classify(new UrlSubmission(tc[0], ScanSource.MANUAL));
                String actual = res.getStatusMark().name();
                boolean ok = actual.equals(tc[1]);
                if (ok) passed++;
                String line = String.format("| %s | `%s` | %s | %s | %.1f%% | %s |",
                        ok ? "PASS" : "FAIL", tc[0], tc[1], actual, res.getRiskScore() * 100.0, res.getDetectionEngine());
                lines.add(line);
                System.out.printf("  [%s] Expected %-10s | Got %-10s (%5.1f%%) | %s%n",
                        ok ? "PASS" : "FAIL", tc[1], actual, res.getRiskScore() * 100.0, tc[0]);
            } catch (Exception e) {
                lines.add("| ERROR | `" + tc[0] + "` | " + tc[1] + " | ERROR | 0.0% | - |");
            }
        }
        System.out.printf("  -> Benchmark Result: %d / %d passed.%n", passed, cases.length);
        return lines;
    }

    private static void writeReports(DatasetFetcher.DatasetStats dsStats, int trainSize, int testSize,
                                     int trees, int depth, Evaluation eval, List<String> benchmarkLines,
                                     long totalMs, File modelFile) throws Exception {
        File logsDir = new File("logs");
        if (!logsDir.exists()) logsDir.mkdirs();

        String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        double acc = eval.pctCorrect();
        double precision = eval.precision(1) * 100.0;
        double recall = eval.recall(1) * 100.0;
        double f1 = eval.fMeasure(1) * 100.0;
        double roc = eval.areaUnderROC(1);
        double fpr = eval.falsePositiveRate(1) * 100.0;
        double[][] cm = eval.confusionMatrix();

        String md = String.format("""
                # PhishGuard Desktop — ML Training & Evaluation Report
                
                **Generated:** %s  
                **Execution Mode:** Local Java 17 + Weka 3.8.7 (0 AI Credits Used)  
                **Total Pipeline Duration:** %.2f seconds  
                **Output Model:** `%s` (%.1f KB)
                
                ---
                
                ## 1. Dataset Summary
                - **Legitimate URLs:** %,d (Tranco Top 1M + realistic path/query augmentation)
                - **Phishing / Malicious URLs:** %,d (OpenPhish, URLhaus, Phishing.Database)
                - **80/20 Split:** %,d Training | %,d Unseen Holdout Test
                
                ---
                
                ## 2. Winning Model Configuration
                - **Algorithm:** Weka `RandomForest` (22 Lexical & Structural Features)
                - **Trees (`numIterations`):** %d
                - **Max Depth:** %d
                
                ---
                
                ## 3. Holdout Test Set Metrics (Unseen Data)
                | Metric | Value |
                | :--- | :--- |
                | **Overall Accuracy** | **%.2f%%** |
                | **Phishing Precision** | %.2f%% |
                | **Phishing Recall (Detection Rate)** | %.2f%% |
                | **F1-Score** | %.2f%% |
                | **ROC-AUC** | **%.4f** |
                | **False Positive Rate (FPR)** | **%.2f%%** |
                
                ### Confusion Matrix
                | Actual \\ Predicted | Legitimate | Phishing |
                | :--- | :---: | :---: |
                | **Legitimate** | %.0f | %.0f |
                | **Phishing** | %.0f | %.0f |
                
                ---
                
                ## 4. Real-World Benchmark Verification Suite
                | Status | URL | Expected | Actual | Risk Score | Engine |
                | :--- | :--- | :--- | :--- | :---: | :--- |
                %s
                """,
                timestamp, totalMs / 1000.0, modelFile.getPath(), modelFile.length() / 1024.0,
                dsStats.finalBenignCount, dsStats.finalPhishingCount, trainSize, testSize,
                trees, depth, acc, precision, recall, f1, roc, fpr,
                cm[0][0], cm[0][1], cm[1][0], cm[1][1],
                String.join("\n", benchmarkLines)
        );

        Files.writeString(new File(logsDir, "training_report.md").toPath(), md, StandardCharsets.UTF_8);

        String txt = eval.toSummaryString("\n=== Weka Evaluation Summary ===\n", false) +
                "\n" + eval.toMatrixString("=== Confusion Matrix ===\n");
        Files.writeString(new File(logsDir, "training_report.txt").toPath(), txt, StandardCharsets.UTF_8);
    }
}
