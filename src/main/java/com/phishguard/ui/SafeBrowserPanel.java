package com.phishguard.ui;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ScanSource;
import com.phishguard.model.ThreatStatus;
import com.phishguard.model.UrlSubmission;
import com.phishguard.service.HybridThreatEngine;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.HyperlinkEvent;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.List;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Tab 4 — 100% Pure Java Safe Search Browser & Inline Link Guard.
 * Supports both live search queries (e.g., "java cybersecurity") and direct URLs.
 * Annotates every link with McAfee-style safety ticks (SAFE / CAUTION / PHISHING)
 * and intercepts clicks with a pre-open safety prompt before launching in your system browser.
 */
public class SafeBrowserPanel extends JPanel {

    private static final Pattern HREF_PATTERN = Pattern.compile("<a[^>]+href\\s*=\\s*[\"']([^\"'#][^\"']*)[\"'][^>]*>(.*?)</a>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern TEXT_URL_PATTERN = Pattern.compile("https?://[^\\s\"'<>]+", Pattern.CASE_INSENSITIVE);

    private final HybridThreatEngine engine;
    private final Consumer<ScanResult> onLinkInspected;
    private final Consumer<Boolean> onToggleProxy;

    private final JTextField searchOrUrlBar;
    private final JButton backBtn;
    private final JButton goBtn;
    private final JButton sampleSearchBtn;
    private final JButton proxyToggleBtn;
    private final JLabel statusInfoLabel;
    private final JEditorPane linkViewerPane;
    private final HttpClient httpClient;

    private final Deque<String> historyStack = new ArrayDeque<>();
    private String currentQueryOrUrl = "";
    private boolean proxyActive = false;

    private static class LinkEntry {
        final String title;
        final String url;

        LinkEntry(String title, String url) {
            this.title = title;
            this.url = url;
        }
    }

    public SafeBrowserPanel(HybridThreatEngine engine, Consumer<ScanResult> onLinkInspected) {
        this(engine, onLinkInspected, null);
    }

    public SafeBrowserPanel(HybridThreatEngine engine,
                            Consumer<ScanResult> onLinkInspected,
                            Consumer<Boolean> onToggleProxy) {
        this.engine = engine;
        this.onLinkInspected = onLinkInspected;
        this.onToggleProxy = onToggleProxy;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(8))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        setLayout(new BorderLayout(0, 12));
        setBorder(new EmptyBorder(14, 18, 14, 18));
        setBackground(new Color(0xF2, 0xF4, 0xF8));

        // Top Search & URL Bar Card
        JPanel topCard = createRoundedCard();
        topCard.setLayout(new BorderLayout(10, 8));
        topCard.setBorder(new EmptyBorder(12, 16, 12, 16));

        JLabel title = new JLabel("Safe Search & Link Guard (100% Pure Java)");
        title.setFont(new Font("Segoe UI", Font.BOLD, 12));
        title.setForeground(new Color(0x26, 0x32, 0x38));

        statusInfoLabel = new JLabel("Search the web or enter a URL to see safety ticks on every link");
        statusInfoLabel.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        statusInfoLabel.setForeground(new Color(0x60, 0x7D, 0x8B));

        JPanel headerRow = new JPanel(new BorderLayout());
        headerRow.setOpaque(false);
        headerRow.add(title, BorderLayout.WEST);
        headerRow.add(statusInfoLabel, BorderLayout.EAST);
        topCard.add(headerRow, BorderLayout.NORTH);

        JPanel navRow = new JPanel(new BorderLayout(8, 0));
        navRow.setOpaque(false);

        backBtn = createStyledButton("Back", new Color(0x54, 0x6E, 0x7A), Color.WHITE);
        backBtn.setEnabled(false);
        backBtn.addActionListener(e -> goBack());

        searchOrUrlBar = new JTextField("java cybersecurity tutorials");
        searchOrUrlBar.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        searchOrUrlBar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC), 1),
                new EmptyBorder(6, 10, 6, 10)
        ));
        searchOrUrlBar.addActionListener(e -> navigate(searchOrUrlBar.getText().trim(), true));

        JPanel leftNav = new JPanel(new BorderLayout(6, 0));
        leftNav.setOpaque(false);
        leftNav.add(backBtn, BorderLayout.WEST);
        leftNav.add(searchOrUrlBar, BorderLayout.CENTER);
        navRow.add(leftNav, BorderLayout.CENTER);

        JPanel btnGroup = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        btnGroup.setOpaque(false);

        sampleSearchBtn = createStyledButton("Sample Results", new Color(0x45, 0x5A, 0x64), Color.WHITE);
        sampleSearchBtn.addActionListener(e -> loadSampleAnnotatedPage());
        btnGroup.add(sampleSearchBtn);

        goBtn = createStyledButton("Search / Scan Links", new Color(0xC0, 0x18, 0x18), Color.WHITE);
        goBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        goBtn.addActionListener(e -> navigate(searchOrUrlBar.getText().trim(), true));
        btnGroup.add(goBtn);

        navRow.add(btnGroup, BorderLayout.EAST);
        topCard.add(navRow, BorderLayout.CENTER);

        add(topCard, BorderLayout.NORTH);

        // Center: HTML Pane showing annotated links with inline tick marks
        JPanel viewerCard = createRoundedCard();
        viewerCard.setLayout(new BorderLayout());
        viewerCard.setBorder(new EmptyBorder(10, 12, 10, 12));

        linkViewerPane = new JEditorPane();
        linkViewerPane.setContentType("text/html");
        linkViewerPane.setEditable(false);
        linkViewerPane.setBackground(Color.WHITE);
        linkViewerPane.addHyperlinkListener(this::handleLinkClick);

        JScrollPane scroll = new JScrollPane(linkViewerPane);
        scroll.setBorder(BorderFactory.createLineBorder(new Color(0xE0, 0xE4, 0xE8)));
        viewerCard.add(scroll, BorderLayout.CENTER);

        add(viewerCard, BorderLayout.CENTER);

        // Optional Footer: Local Browser Proxy toggle
        JPanel footer = new JPanel(new BorderLayout(10, 0));
        footer.setOpaque(false);
        JLabel proxyHint = new JLabel("Tip: Click any link above to verify & open safely, or enable the optional Java Web Proxy (127.0.0.1:8888) for external browsers.");
        proxyHint.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        proxyHint.setForeground(new Color(0x60, 0x7D, 0x8B));

        proxyToggleBtn = createStyledButton("Browser Proxy: OFF", new Color(0x45, 0x5A, 0x64), Color.WHITE);
        proxyToggleBtn.setFont(new Font("Segoe UI", Font.BOLD, 11));
        proxyToggleBtn.addActionListener(e -> {
            proxyActive = !proxyActive;
            setProxyState(proxyActive);
            if (this.onToggleProxy != null) {
                this.onToggleProxy.accept(proxyActive);
            }
        });

        footer.add(proxyHint, BorderLayout.WEST);
        footer.add(proxyToggleBtn, BorderLayout.EAST);
        add(footer, BorderLayout.SOUTH);

        loadSampleAnnotatedPage();
    }

    public void setProxyState(boolean active) {
        this.proxyActive = active;
        if (active) {
            proxyToggleBtn.setText("Browser Proxy: ON (8888)");
            proxyToggleBtn.setBackground(new Color(0x0D, 0x47, 0xA1));
        } else {
            proxyToggleBtn.setText("Browser Proxy: OFF");
            proxyToggleBtn.setBackground(new Color(0x45, 0x5A, 0x64));
        }
    }

    private void goBack() {
        if (!historyStack.isEmpty()) {
            String prev = historyStack.pop();
            backBtn.setEnabled(!historyStack.isEmpty());
            searchOrUrlBar.setText(prev);
            navigate(prev, false);
        }
    }

    private void navigate(String input, boolean pushHistory) {
        if (input == null || input.isEmpty()) return;
        if (pushHistory && !currentQueryOrUrl.isEmpty() && !currentQueryOrUrl.equals(input)) {
            historyStack.push(currentQueryOrUrl);
            backBtn.setEnabled(true);
        }
        currentQueryOrUrl = input;

        boolean looksLikeUrl = input.startsWith("http://") || input.startsWith("https://")
                || (!input.contains(" ") && input.contains("."));

        if (looksLikeUrl) {
            String target = (input.startsWith("http://") || input.startsWith("https://")) ? input : "https://" + input;
            searchOrUrlBar.setText(target);
            fetchAndAnnotatePage(target, false);
        } else {
            String searchUrl = "https://html.duckduckgo.com/html/?q=" + URLEncoder.encode(input, StandardCharsets.UTF_8);
            fetchAndAnnotatePage(searchUrl, true);
        }
    }

    private void loadSampleAnnotatedPage() {
        List<LinkEntry> samples = List.of(
                new LinkEntry("Google Search — Java Cybersecurity", "https://www.google.com/search?q=java+cybersecurity"),
                new LinkEntry("PhishGuard Desktop GitHub Repository", "https://github.com/arya-ayyappa-halambi/PhishGuard-Desktop/blob/main/README.md"),
                new LinkEntry("BMSCE Academics Portal", "https://www.bmsce.ac.in/academics/computer-science"),
                new LinkEntry("Wikipedia — Transport Layer Security", "https://en.wikipedia.org/wiki/Transport_Layer_Security"),
                new LinkEntry("Unverified .xyz Portal", "https://mysite.xyz/home"),
                new LinkEntry("PayPal Account Verification Clone (Phishing)", "https://paypal-login-security.account-update.xyz/verify"),
                new LinkEntry("Direct IPv4 Admin Login Trap (Phishing)", "http://192.168.1.1/admin/login.php"),
                new LinkEntry("Authority '@' Credential Trap (Phishing)", "https://google.com@evil-login-portal.com/auth"),
                new LinkEntry("Chase Reactivation Scam (Blacklisted)", "https://chase-online-reactivation.biz/account")
        );
        renderAnnotatedLinks("Sample Search & Web Links (Click any link to test Pre-Open Guard)", samples);
    }

    private void fetchAndAnnotatePage(String targetUrl, boolean isSearch) {
        goBtn.setEnabled(false);
        statusInfoLabel.setText(isSearch ? "Searching & scanning results..." : "Fetching & scanning page links...");

        new Thread(() -> {
            try {
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(targetUrl))
                        .header("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")
                        .timeout(Duration.ofSeconds(10))
                        .GET()
                        .build();
                HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
                String body = resp.body() != null ? resp.body() : "";
                List<LinkEntry> extracted = extractLinksFromHtml(targetUrl, body, 35);

                SwingUtilities.invokeLater(() -> {
                    goBtn.setEnabled(true);
                    if (extracted.isEmpty()) {
                        statusInfoLabel.setText("No outbound links found");
                        linkViewerPane.setText("<html><body style='font-family:Segoe UI,sans-serif;padding:16px;'><h3>No links found for: " + escapeHtml(currentQueryOrUrl) + "</h3></body></html>");
                    } else {
                        String heading = isSearch
                                ? "Live Safe Search Results for: \"" + currentQueryOrUrl + "\""
                                : "Annotated Links from: " + targetUrl;
                        renderAnnotatedLinks(heading, extracted);
                    }
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    goBtn.setEnabled(true);
                    statusInfoLabel.setText("Could not fetch page: " + ex.getMessage());
                    JOptionPane.showMessageDialog(this, "Unable to fetch results: " + ex.getMessage(), "Safe Browser Notice", JOptionPane.WARNING_MESSAGE);
                });
            }
        }).start();
    }

    private void renderAnnotatedLinks(String heading, List<LinkEntry> entries) {
        StringBuilder html = new StringBuilder();
        html.append("<html><body style='font-family:Segoe UI,Arial,sans-serif;padding:14px;background:#ffffff;color:#212529;'>");
        html.append("<h3 style='margin-top:0;color:#181A20;'>").append(escapeHtml(heading)).append("</h3>");
        html.append("<p style='font-size:12px;color:#546E7A;margin-bottom:14px;'>Every link below has a live PhishGuard safety tick. Click any link to verify before opening in your browser.</p>");
        html.append("<table style='width:100%;border-collapse:collapse;'>");

        int safeCount = 0, warnCount = 0, dangerCount = 0;

        for (LinkEntry entry : entries) {
            try {
                ScanResult res = engine.classify(new UrlSubmission(entry.url, ScanSource.MANUAL), false);
                ThreatStatus status = res.getStatusMark();
                String badgeBg;
                String badgeText;

                if (status == ThreatStatus.SAFE) {
                    safeCount++;
                    badgeBg = "#1B5E20";
                    badgeText = String.format("&#10004; SAFE (%.1f%%)", res.getVerdictConfidencePercent());
                } else if (status == ThreatStatus.SUSPICIOUS) {
                    warnCount++;
                    badgeBg = "#E65100";
                    badgeText = String.format("&#9888; CAUTION (%.1f%%)", res.getRiskScore() * 100.0);
                } else {
                    dangerCount++;
                    badgeBg = "#B71C1C";
                    badgeText = String.format("&#10008; PHISHING (%.1f%%)", res.getRiskScore() * 100.0);
                }

                String displayTitle = (entry.title != null && !entry.title.isEmpty()) ? entry.title : entry.url;
                html.append("<tr style='border-bottom:1px solid #ECEFF1;'>");
                html.append("<td style='padding:9px 6px;width:155px;vertical-align:top;white-space:nowrap;'>")
                    .append("<span style='background:").append(badgeBg)
                    .append(";color:#FFFFFF;font-weight:bold;font-size:11px;padding:3px 8px;'>")
                    .append(badgeText).append("</span></td>");
                html.append("<td style='padding:8px 6px;'>")
                    .append("<div style='font-size:13px;font-weight:bold;margin-bottom:2px;'>")
                    .append("<a href='").append(escapeHtml(entry.url)).append("' style='color:#0D47A1;text-decoration:none;'>")
                    .append(escapeHtml(displayTitle)).append("</a></div>")
                    .append("<div style='font-size:11px;color:#546E7A;'>").append(escapeHtml(entry.url)).append("</div>")
                    .append("</td>");
                html.append("</tr>");
            } catch (Exception ignored) {}
        }

        html.append("</table></body></html>");
        linkViewerPane.setText(html.toString());
        linkViewerPane.setCaretPosition(0);
        statusInfoLabel.setText(String.format("Scanned %d links: %d Safe | %d Caution | %d Phishing",
                entries.size(), safeCount, warnCount, dangerCount));
    }

    private void handleLinkClick(HyperlinkEvent e) {
        if (e.getEventType() != HyperlinkEvent.EventType.ACTIVATED) return;
        String clickedUrl = e.getDescription();
        if (clickedUrl == null || clickedUrl.isEmpty()) return;

        try {
            ScanResult res = engine.classify(new UrlSubmission(clickedUrl, ScanSource.MANUAL), true);
            if (onLinkInspected != null) {
                onLinkInspected.accept(res);
            }

            StringBuilder reasons = new StringBuilder();
            for (String r : res.getTopRiskIndicators()) {
                reasons.append("• ").append(r).append("\n");
            }

            if (res.getStatusMark() == ThreatStatus.SAFE) {
                Object[] opts = {"Open in Browser", "Cancel"};
                int choice = JOptionPane.showOptionDialog(
                        this,
                        "Link Verified SAFE\n\n" +
                                "URL: " + clickedUrl + "\n" +
                                "Assessment: " + res.getConfidenceMeaningLabel() + "\n\n" +
                                "Security Findings:\n" + reasons + "\n" +
                                "Open this link in your default browser?",
                        "PhishGuard Link Check — Safe",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.INFORMATION_MESSAGE,
                        new VectorIcon(VectorIcon.Type.CHECK, 32, new Color(0x1B, 0x5E, 0x20)),
                        opts,
                        opts[0]
                );
                if (choice == 0) {
                    openInSystemBrowser(clickedUrl);
                }
            } else {
                Object[] opts = {"Stay Safe (Do Not Open)", "Open Anyway (Risky)"};
                int choice = JOptionPane.showOptionDialog(
                        this,
                        "WARNING: Dangerous Link Detected!\n\n" +
                                "URL: " + clickedUrl + "\n" +
                                "Verdict: " + res.getStatusMark().getLabel() + "\n" +
                                "Assessment: " + res.getConfidenceMeaningLabel() + "\n\n" +
                                "Why it was flagged:\n" + reasons + "\n" +
                                "PhishGuard recommends NOT opening this link.",
                        "PhishGuard Link Guard — Blocked",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE,
                        new VectorIcon(VectorIcon.Type.CROSS, 32, new Color(0xB7, 0x1C, 0x1C)),
                        opts,
                        opts[0]
                );
                if (choice == 1) {
                    openInSystemBrowser(clickedUrl);
                }
            }
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Error checking link: " + ex.getMessage(), "Link Check Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void openInSystemBrowser(String url) {
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI.create(url));
            }
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not launch browser: " + ex.getMessage(), "Browser Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private List<LinkEntry> extractLinksFromHtml(String baseUrl, String html, int limit) {
        Map<String, LinkEntry> unique = new LinkedHashMap<>();
        URI base = URI.create(baseUrl);

        Matcher m = HREF_PATTERN.matcher(html);
        while (m.find() && unique.size() < limit) {
            String raw = m.group(1).trim();
            String innerText = m.group(2).replaceAll("<[^>]+>", " ").replaceAll("\\s+", " ").trim();
            if (raw.startsWith("javascript:") || raw.startsWith("mailto:") || raw.startsWith("tel:")) continue;

            // Unwrap DuckDuckGo redirect links (?uddg=https%3A%2F%2F...)
            if (raw.contains("uddg=")) {
                try {
                    int idx = raw.indexOf("uddg=") + 5;
                    int end = raw.indexOf('&', idx);
                    String enc = end > 0 ? raw.substring(idx, end) : raw.substring(idx);
                    raw = URLDecoder.decode(enc, StandardCharsets.UTF_8);
                } catch (Exception ignored) {}
            }

            try {
                URI resolved = base.resolve(raw);
                String s = resolved.toString();
                if ((s.startsWith("http://") || s.startsWith("https://"))
                        && !s.contains("duckduckgo.com/y.js")
                        && !s.contains("duckduckgo.com/l/")
                        && !s.equals("https://html.duckduckgo.com/html/")) {
                    unique.putIfAbsent(s, new LinkEntry(innerText, s));
                }
            } catch (Exception ignored) {}
        }

        if (unique.isEmpty()) {
            Matcher tm = TEXT_URL_PATTERN.matcher(html);
            while (tm.find() && unique.size() < limit) {
                String u = tm.group();
                unique.putIfAbsent(u, new LinkEntry(u, u));
            }
        }
        return new ArrayList<>(unique.values());
    }

    private JPanel createRoundedCard() {
        JPanel card = new JPanel() {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(Color.WHITE);
                g2.fill(new RoundRectangle2D.Double(0, 0, getWidth(), getHeight(), 12, 12));
                g2.setColor(new Color(0xDC, 0xE1, 0xE7));
                g2.draw(new RoundRectangle2D.Double(0, 0, getWidth() - 1, getHeight() - 1, 12, 12));
                g2.dispose();
            }
        };
        card.setOpaque(false);
        return card;
    }

    private JButton createStyledButton(String text, Color bg, Color fg) {
        JButton btn = new JButton(text) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(getBackground());
                g2.fill(new RoundRectangle2D.Double(0, 0, getWidth(), getHeight(), 8, 8));
                g2.dispose();
                super.paintComponent(g);
            }
        };
        btn.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        btn.setBackground(bg);
        btn.setForeground(fg);
        btn.setOpaque(false);
        btn.setContentAreaFilled(false);
        btn.setBorder(new EmptyBorder(7, 14, 7, 14));
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return btn;
    }

    private String escapeHtml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
