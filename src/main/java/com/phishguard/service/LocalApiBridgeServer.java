package com.phishguard.service;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ScanSource;
import com.phishguard.model.UrlSubmission;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.swing.*;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lightweight localhost HTTP bridge (127.0.0.1:8765) powered by Java's built-in HttpServer.
 * Connects the PhishGuard Chrome/Edge/Brave Extension to the 500k-trained Java ML engine.
 */
public class LocalApiBridgeServer {
    private static final Logger LOGGER = Logger.getLogger(LocalApiBridgeServer.class.getName());
    public static final int DEFAULT_PORT = 8765;
    private static final Pattern JSON_STRING_ARRAY = Pattern.compile("\"([^\"]+)\"");

    private final HybridThreatEngine engine;
    private final Consumer<ScanResult> onThreatLogged;
    private final int port;
    private HttpServer server;

    public LocalApiBridgeServer(HybridThreatEngine engine, Consumer<ScanResult> onThreatLogged) {
        this(engine, onThreatLogged, DEFAULT_PORT);
    }

    public LocalApiBridgeServer(HybridThreatEngine engine, Consumer<ScanResult> onThreatLogged, int port) {
        this.engine = engine;
        this.onThreatLogged = onThreatLogged;
        this.port = port;
    }

    public synchronized boolean start() {
        if (server != null) return true;
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 0);
            server.setExecutor(Executors.newFixedThreadPool(4));
            server.createContext("/api/health", this::handleHealth);
            server.createContext("/api/scan", this::handleSingleScan);
            server.createContext("/api/scan-batch", this::handleBatchScan);
            server.start();
            LOGGER.info("PhishGuard Extension Bridge listening on http://127.0.0.1:" + port);
            return true;
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "Could not start Extension Bridge on port " + port + ": " + e.getMessage());
            return false;
        }
    }

    public synchronized void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
            LOGGER.info("PhishGuard Extension Bridge stopped.");
        }
    }

    private void handleHealth(HttpExchange ex) throws IOException {
        if (handleCorsPreflight(ex)) return;
        sendJson(ex, 200, "{\"status\":\"ok\",\"engine\":\"PhishGuard-Java17-500k-RF\"}");
    }

    private void handleSingleScan(HttpExchange ex) throws IOException {
        if (handleCorsPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String body = readBody(ex);
        String url = extractJsonField(body, "url");
        boolean persist = body.contains("\"persist\":true") || body.contains("\"persist\": true");

        if (url == null || url.isEmpty()) {
            sendJson(ex, 400, "{\"error\":\"Missing url\"}");
            return;
        }

        try {
            ScanResult res = engine.classify(new UrlSubmission(url, ScanSource.MANUAL), persist);
            if (persist && onThreatLogged != null) {
                SwingUtilities.invokeLater(() -> onThreatLogged.accept(res));
            }
            sendJson(ex, 200, resultToJson(res));
        } catch (Exception e) {
            sendJson(ex, 400, "{\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    private void handleBatchScan(HttpExchange ex) throws IOException {
        if (handleCorsPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String body = readBody(ex);
        List<String> urls = extractUrlsArray(body);

        StringBuilder json = new StringBuilder("{\"results\":[");
        int count = 0;
        for (String u : urls) {
            if (count >= 60) break; // cap batch size per request
            try {
                ScanResult res = engine.classify(new UrlSubmission(u, ScanSource.MANUAL), false);
                if (count > 0) json.append(",");
                json.append(resultToJson(res));
                count++;
            } catch (Exception ignored) {}
        }
        json.append("]}");
        sendJson(ex, 200, json.toString());
    }

    private String resultToJson(ScanResult res) {
        StringBuilder reasons = new StringBuilder("[");
        List<String> list = res.getTopRiskIndicators();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) reasons.append(",");
            reasons.append("\"").append(escapeJson(list.get(i))).append("\"");
        }
        reasons.append("]");

        return String.format(java.util.Locale.US,
                "{\"url\":\"%s\",\"status\":\"%s\",\"riskScore\":%.4f,\"verdictConfidence\":%.1f,\"confidenceText\":\"%s\",\"engine\":\"%s\",\"reasons\":%s}",
                escapeJson(res.getUrl()),
                res.getStatusMark().name(),
                res.getRiskScore(),
                res.getVerdictConfidencePercent(),
                escapeJson(res.getConfidenceMeaningLabel()),
                escapeJson(res.getDetectionEngine()),
                reasons
        );
    }

    private boolean handleCorsPreflight(HttpExchange ex) throws IOException {
        ex.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
        ex.getResponseHeaders().add("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        ex.getResponseHeaders().add("Access-Control-Allow-Headers", "Content-Type");
        if ("OPTIONS".equalsIgnoreCase(ex.getRequestMethod())) {
            ex.sendResponseHeaders(204, -1);
            ex.close();
            return true;
        }
        return false;
    }

    private void sendJson(HttpExchange ex, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private String readBody(HttpExchange ex) throws IOException {
        try (InputStream is = ex.getRequestBody()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private String extractJsonField(String json, String key) {
        Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
        Matcher m = p.matcher(json);
        if (m.find()) {
            return m.group(1).replace("\\\"", "\"").replace("\\\\", "\\");
        }
        return null;
    }

    private List<String> extractUrlsArray(String json) {
        List<String> urls = new ArrayList<>();
        int idx = json.indexOf("\"urls\"");
        if (idx < 0) return urls;
        int start = json.indexOf('[', idx);
        int end = json.indexOf(']', start);
        if (start < 0 || end < 0) return urls;

        String arr = json.substring(start + 1, end);
        Matcher m = JSON_STRING_ARRAY.matcher(arr);
        while (m.find()) {
            String u = m.group(1);
            if (u.startsWith("http://") || u.startsWith("https://")) {
                urls.add(u);
            }
        }
        return urls;
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", " ")
                .replace("\r", " ");
    }
}
