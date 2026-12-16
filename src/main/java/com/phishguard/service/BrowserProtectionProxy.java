package com.phishguard.service;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ScanSource;
import com.phishguard.model.ThreatStatus;
import com.phishguard.model.UrlSubmission;

import javax.swing.*;
import java.awt.GraphicsEnvironment;
import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * 100% Pure Java Local Browser Protection Proxy (127.0.0.1:8888).
 * Intercepts HTTP and HTTPS (CONNECT) navigation from any browser (Safari, Chrome, Edge, Firefox),
 * classifies target URLs/hosts via HybridThreatEngine, and blocks or prompts before opening dangerous links.
 */
public class BrowserProtectionProxy {
    private static final Logger LOGGER = Logger.getLogger(BrowserProtectionProxy.class.getName());
    public static final int DEFAULT_PORT = 8888;

    private final HybridThreatEngine engine;
    private final Consumer<ScanResult> onThreatInspected;
    private final int port;

    private volatile boolean running = false;
    private ServerSocket serverSocket;
    private Thread acceptThread;
    private ExecutorService workerPool;

    private final Set<String> sessionAllowedHosts = ConcurrentHashMap.newKeySet();
    private final Set<String> sessionBlockedHosts = ConcurrentHashMap.newKeySet();
    private final Set<String> sessionAllowedUrls = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean promptOpen = new AtomicBoolean(false);

    private static final Set<String> TRUSTED_INFRA_SUFFIXES = Set.of(
            ".google.com", ".googleapis.com", ".gstatic.com", ".youtube.com", ".googlevideo.com",
            ".apple.com", ".icloud.com", ".mzstatic.com", ".microsoft.com", ".live.com", ".office.com",
            ".github.com", ".githubusercontent.com", ".cloudflare.com", ".mozilla.org", ".digicert.com"
    );

    public BrowserProtectionProxy(HybridThreatEngine engine, Consumer<ScanResult> onThreatInspected) {
        this(engine, onThreatInspected, DEFAULT_PORT);
    }

    public BrowserProtectionProxy(HybridThreatEngine engine, Consumer<ScanResult> onThreatInspected, int port) {
        this.engine = engine;
        this.onThreatInspected = onThreatInspected;
        this.port = port;
    }

    public synchronized boolean startProxy() {
        if (running) return true;
        try {
            serverSocket = new ServerSocket(port, 50, InetAddress.getByName("127.0.0.1"));
            workerPool = Executors.newCachedThreadPool();
            running = true;
            acceptThread = new Thread(this::acceptLoop, "PhishGuard-BrowserProxy");
            acceptThread.setDaemon(true);
            acceptThread.start();
            LOGGER.info("Pure-Java Browser Protection Proxy listening on 127.0.0.1:" + port);
            return true;
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "Could not start Browser Protection Proxy on port " + port + ": " + e.getMessage());
            running = false;
            return false;
        }
    }

    public synchronized void stopProxy() {
        running = false;
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException ignored) {}
        if (workerPool != null) {
            workerPool.shutdownNow();
        }
        LOGGER.info("Browser Protection Proxy stopped.");
    }

    public boolean isRunning() {
        return running;
    }

    public int getPort() {
        return port;
    }

    private void acceptLoop() {
        while (running && serverSocket != null && !serverSocket.isClosed()) {
            try {
                Socket client = serverSocket.accept();
                workerPool.submit(() -> handleClient(client));
            } catch (IOException e) {
                if (running) {
                    LOGGER.log(Level.FINE, "Proxy accept notice: {0}", e.getMessage());
                }
            }
        }
    }

    private void handleClient(Socket clientSocket) {
        try (clientSocket) {
            clientSocket.setSoTimeout(15000);
            InputStream clientIn = clientSocket.getInputStream();
            OutputStream clientOut = clientSocket.getOutputStream();

            BufferedReader reader = new BufferedReader(new InputStreamReader(clientIn, StandardCharsets.ISO_8859_1));
            String requestLine = reader.readLine();
            if (requestLine == null || requestLine.isEmpty()) return;

            String[] parts = requestLine.split(" ");
            if (parts.length < 3) return;

            String method = parts[0].trim();
            String target = parts[1].trim();

            // Read headers
            StringBuilder headers = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null && !line.isEmpty()) {
                headers.append(line).append("\r\n");
            }

            if ("CONNECT".equalsIgnoreCase(method)) {
                handleHttpsConnect(target, clientIn, clientOut);
            } else {
                handleHttpRequest(method, target, headers.toString(), clientIn, clientOut);
            }
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Proxy client connection closed: {0}", e.getMessage());
        }
    }

    private void handleHttpsConnect(String target, InputStream clientIn, OutputStream clientOut) throws IOException {
        String host = target;
        int portNum = 443;
        int colon = target.indexOf(':');
        if (colon > 0) {
            host = target.substring(0, colon);
            try {
                portNum = Integer.parseInt(target.substring(colon + 1));
            } catch (NumberFormatException ignored) {}
        }

        String lowerHost = host.toLowerCase();
        if (sessionBlockedHosts.contains(lowerHost)) {
            clientOut.write("HTTP/1.1 403 Forbidden by PhishGuard\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            clientOut.flush();
            return;
        }

        if (!sessionAllowedHosts.contains(lowerHost) && !isTrustedInfraHost(lowerHost)) {
            try {
                ScanResult result = engine.classify(new UrlSubmission("https://" + host, ScanSource.MANUAL));
                notifyUI(result);

                // Only interrupt with a modal prompt for high-confidence PHISHING (not background SUSPICIOUS)
                if (result.getStatusMark() == ThreatStatus.PHISHING) {
                    boolean allow = promptUserAllow("https://" + host, result);
                    if (!allow) {
                        sessionBlockedHosts.add(lowerHost);
                        clientOut.write("HTTP/1.1 403 Forbidden by PhishGuard\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                        clientOut.flush();
                        return;
                    }
                    sessionAllowedHosts.add(lowerHost);
                } else {
                    sessionAllowedHosts.add(lowerHost);
                }
            } catch (Exception ignored) {}
        }

        try (Socket remote = new Socket(host, portNum)) {
            clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            clientOut.flush();

            Thread t1 = new Thread(() -> pipeStream(clientIn, getOutQuietly(remote)));
            t1.setDaemon(true);
            t1.start();
            pipeStream(remote.getInputStream(), clientOut);
        } catch (IOException e) {
            clientOut.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            clientOut.flush();
        }
    }

    private void handleHttpRequest(String method, String targetUrl, String headers,
                                   InputStream clientIn, OutputStream clientOut) throws IOException {
        // Handle "Proceed Anyway" override callback from warning page
        if (targetUrl.contains("/__phishguard_allow?url=")) {
            String encoded = targetUrl.substring(targetUrl.indexOf("url=") + 4);
            String allowedUrl = URLDecoder.decode(encoded, StandardCharsets.UTF_8);
            sessionAllowedUrls.add(allowedUrl);
            String redirect = "HTTP/1.1 302 Found\r\nLocation: " + allowedUrl + "\r\nContent-Length: 0\r\n\r\n";
            clientOut.write(redirect.getBytes(StandardCharsets.ISO_8859_1));
            clientOut.flush();
            return;
        }

        if (!sessionAllowedUrls.contains(targetUrl)) {
            try {
                ScanResult result = engine.classify(new UrlSubmission(targetUrl, ScanSource.MANUAL));
                notifyUI(result);

                if (result.getStatusMark() != ThreatStatus.SAFE) {
                    String html = buildWarningHtml(targetUrl, result);
                    byte[] body = html.getBytes(StandardCharsets.UTF_8);
                    String resp = "HTTP/1.1 403 Forbidden\r\n" +
                            "Content-Type: text/html; charset=UTF-8\r\n" +
                            "Content-Length: " + body.length + "\r\n" +
                            "Connection: close\r\n\r\n";
                    clientOut.write(resp.getBytes(StandardCharsets.ISO_8859_1));
                    clientOut.write(body);
                    clientOut.flush();
                    return;
                }
            } catch (Exception ignored) {}
        }

        // Forward safe HTTP request
        try {
            java.net.URI uri = java.net.URI.create(targetUrl);
            String host = uri.getHost();
            int p = uri.getPort() > 0 ? uri.getPort() : 80;
            String path = (uri.getRawPath() == null || uri.getRawPath().isEmpty()) ? "/" : uri.getRawPath();
            if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();

            try (Socket remote = new Socket(host, p)) {
                OutputStream rOut = remote.getOutputStream();
                String req = method + " " + path + " HTTP/1.1\r\n" + headers.replaceAll("(?i)Proxy-Connection:.*\\r\\n", "") + "Connection: close\r\n\r\n";
                rOut.write(req.getBytes(StandardCharsets.ISO_8859_1));
                rOut.flush();
                pipeStream(remote.getInputStream(), clientOut);
            }
        } catch (Exception e) {
            clientOut.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            clientOut.flush();
        }
    }

    private boolean promptUserAllow(String url, ScanResult result) {
        if (GraphicsEnvironment.isHeadless()) return false;
        // Never stack multiple modal popups: if one is already open, block background retries silently
        if (!promptOpen.compareAndSet(false, true)) {
            return false;
        }
        CompletableFuture<Boolean> decision = new CompletableFuture<>();
        SwingUtilities.invokeLater(() -> {
            try {
                StringBuilder reasons = new StringBuilder();
                for (String r : result.getTopRiskIndicators()) {
                    reasons.append("• ").append(r).append("\n");
                }
                Object[] options = {"Block & Stay Safe", "Open Anyway"};
                int choice = JOptionPane.showOptionDialog(
                        null,
                        "PhishGuard intercepted a dangerous site:\n\n" +
                                "Target: " + url + "\n" +
                                "Verdict: " + result.getStatusMark().getLabel() + "\n" +
                                "Assessment: " + result.getConfidenceMeaningLabel() + "\n\n" +
                                "Reasons:\n" + reasons + "\n" +
                                "Block this site or open it anyway?",
                        "PhishGuard Browser Warning",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE,
                        null,
                        options,
                        options[0]
                );
                decision.complete(choice == 1);
            } finally {
                promptOpen.set(false);
            }
        });
        try {
            return decision.get();
        } catch (Exception e) {
            promptOpen.set(false);
            return false;
        }
    }

    private String buildWarningHtml(String url, ScanResult result) {
        String bg = result.getStatusMark() == ThreatStatus.PHISHING ? "#B71C1C" : "#E65100";
        StringBuilder reasonsHtml = new StringBuilder();
        for (String r : result.getTopRiskIndicators()) {
            reasonsHtml.append("<li>").append(escapeHtml(r)).append("</li>");
        }
        String allowHref = "http://phishguard.local/__phishguard_allow?url=" +
                java.net.URLEncoder.encode(url, StandardCharsets.UTF_8);

        return """
                <!DOCTYPE html>
                <html>
                <head><meta charset="UTF-8"><title>PhishGuard Browser Protection</title></head>
                <body style="margin:0;font-family:-apple-system,Segoe UI,sans-serif;background:#181A20;color:#fff;display:flex;align-items:center;justify-content:center;min-height:100vh;">
                  <div style="max-width:580px;background:#222630;border-top:6px solid %s;border-radius:12px;padding:32px;box-shadow:0 12px 32px rgba(0,0,0,0.45);">
                    <div style="font-size:13px;font-weight:700;letter-spacing:1px;color:#EF5350;">PHISHGUARD BROWSER PROTECTION</div>
                    <h1 style="margin:10px 0 8px;font-size:24px;">Dangerous Link Blocked</h1>
                    <p style="color:#CFD8DC;font-size:14px;word-break:break-all;"><strong>URL:</strong> %s</p>
                    <p style="background:%s;display:inline-block;padding:6px 12px;border-radius:6px;font-weight:700;font-size:13px;">%s — %s</p>
                    <ul style="color:#E0E0E0;font-size:13px;line-height:1.6;margin:16px 0;">%s</ul>
                    <div style="margin-top:24px;display:flex;gap:12px;">
                      <button onclick="history.back()" style="background:#1B5E20;color:#fff;border:none;padding:12px 20px;border-radius:8px;font-weight:700;cursor:pointer;font-size:14px;">Go Back to Safety</button>
                      <a href="%s" style="background:transparent;color:#B0BEC5;border:1px solid #546E7A;padding:12px 18px;border-radius:8px;text-decoration:none;font-size:13px;">Proceed Anyway (Allow Once)</a>
                    </div>
                  </div>
                </body>
                </html>
                """.formatted(bg, escapeHtml(url), bg, result.getStatusMark().getLabel(),
                escapeHtml(result.getConfidenceMeaningLabel()), reasonsHtml.toString(), allowHref);
    }

    private boolean isTrustedInfraHost(String host) {
        for (String suffix : TRUSTED_INFRA_SUFFIXES) {
            if (host.equals(suffix.substring(1)) || host.endsWith(suffix)) {
                return true;
            }
        }
        return false;
    }

    private String escapeHtml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private void notifyUI(ScanResult result) {
        if (onThreatInspected != null && result != null) {
            SwingUtilities.invokeLater(() -> onThreatInspected.accept(result));
        }
    }

    private OutputStream getOutQuietly(Socket s) {
        try {
            return s.getOutputStream();
        } catch (IOException e) {
            return OutputStream.nullOutputStream();
        }
    }

    private void pipeStream(InputStream in, OutputStream out) {
        byte[] buf = new byte[8192];
        int len;
        try {
            while ((len = in.read(buf)) != -1) {
                out.write(buf, 0, len);
                out.flush();
            }
        } catch (IOException ignored) {}
    }
}
