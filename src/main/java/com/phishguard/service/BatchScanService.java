package com.phishguard.service;

import com.phishguard.exception.EmptyBatchFileException;
import com.phishguard.exception.InvalidUrlException;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ScanSource;
import com.phishguard.model.UrlSubmission;

import java.io.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Service providing high-speed file import and CSV export capabilities.
 */
public class BatchScanService {

    private final HybridThreatEngine engine;

    public BatchScanService(HybridThreatEngine engine) {
        this.engine = engine;
    }

    /**
     * Reads a plain text file of URLs (one per line) and performs batch threat classification.
     */
    public List<ScanResult> processBatchFile(File txtFile) throws IOException, EmptyBatchFileException {
        if (txtFile == null || !txtFile.exists() || txtFile.length() == 0) {
            throw new EmptyBatchFileException("The selected batch file is missing or empty.");
        }

        List<ScanResult> results = new ArrayList<>();
        int validUrlCount = 0;

        try (BufferedReader reader = new BufferedReader(new FileReader(txtFile))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String candidate = line.trim();
                if (candidate.isEmpty() || candidate.startsWith("#")) {
                    continue;
                }
                validUrlCount++;
                try {
                    UrlSubmission sub = new UrlSubmission(candidate, ScanSource.BATCH_FILE);
                    ScanResult res = engine.classify(sub);
                    results.add(res);
                } catch (InvalidUrlException e) {
                    // Skip or create an error record
                }
            }
        }

        if (validUrlCount == 0 || results.isEmpty()) {
            throw new EmptyBatchFileException("No inspectable URLs found in file: " + txtFile.getName());
        }

        return results;
    }

    /**
     * Exports a list of scan history audits to a structured CSV report.
     */
    public void exportAuditReportCsv(List<ScanResult> audits, File destinationFile) throws IOException {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(destinationFile))) {
            // Write RFC 4180 CSV header
            writer.write("Scan ID,Target URL,Source Type,Detection Engine,Risk Confidence,Status Mark,Scanned Timestamp,Lexical Telemetry\n");
            for (ScanResult r : audits) {
                String row = String.format("\"%s\",\"%s\",\"%s\",\"%s\",\"%.2f%%\",\"%s\",\"%s\",\"%s\"\n",
                        escapeCsv(r.getScanId()),
                        escapeCsv(r.getUrl()),
                        escapeCsv(r.getSourceType().name()),
                        escapeCsv(r.getDetectionEngine()),
                        r.getRiskScore() * 100.0,
                        escapeCsv(r.getStatusMark().name()),
                        r.getScannedAt() != null ? r.getScannedAt().toString() : "",
                        escapeCsv(r.getLexicalTelemetry() != null ? r.getLexicalTelemetry() : "")
                );
                writer.write(row);
            }
        }
    }

    private String escapeCsv(String input) {
        if (input == null) return "";
        return input.replace("\"", "\"\"");
    }
}
