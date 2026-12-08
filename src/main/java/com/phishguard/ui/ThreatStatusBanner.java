package com.phishguard.ui;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ThreatStatus;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.util.function.Consumer;

/**
 * McAfee WebAdvisor / Browser Protection style top security header.
 * Clearly communicates Protection status, Verdict, and exact Confidence Meaning.
 */
public class ThreatStatusBanner extends JPanel {

    private final JLabel brandLabel;
    private final JLabel statusMarkBadge;
    private final JLabel confidenceBadge;
    private final JLabel urlPreviewLabel;
    private final JButton toggleAutoScanBtn;
    private final JButton toggleBadgeVisibilityBtn;
    private final JButton toggleProxyBtn;

    private boolean isMonitoring = true;
    private boolean isBadgeVisible = true;
    private boolean isProxyActive = false;
    private final Consumer<Boolean> onToggleMonitoring;
    private final Consumer<Boolean> onToggleBadgeVisibility;
    private final Consumer<Boolean> onToggleProxy;

    public ThreatStatusBanner(Consumer<Boolean> onToggleMonitoring,
                              Consumer<Boolean> onToggleBadgeVisibility,
                              Consumer<Boolean> onToggleProxy) {
        this.onToggleMonitoring = onToggleMonitoring;
        this.onToggleBadgeVisibility = onToggleBadgeVisibility;
        this.onToggleProxy = onToggleProxy;

        setLayout(new BorderLayout(14, 0));
        setOpaque(true);
        setBackground(new Color(0x18, 0x1A, 0x20)); // McAfee-inspired obsidian dark header
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 2, 0, new Color(0xC0, 0x18, 0x18)), // Signature security crimson accent line
                new EmptyBorder(10, 18, 10, 18)
        ));

        // Left: Brand Shield + Verdict Pill + Clear Confidence Meaning
        JPanel leftPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        leftPanel.setOpaque(false);

        brandLabel = new JLabel("PHISHGUARD");
        brandLabel.setIcon(new VectorIcon(VectorIcon.Type.SHIELD, 18, new Color(0xE5, 0x39, 0x35)));
        brandLabel.setIconTextGap(8);
        brandLabel.setFont(new Font("Segoe UI", Font.BOLD, 15));
        brandLabel.setForeground(Color.WHITE);

        statusMarkBadge = createPillBadge("PROTECTED", new Color(0x1B, 0x5E, 0x20), new VectorIcon(VectorIcon.Type.CHECK, 12, Color.WHITE));
        confidenceBadge = createPillBadge("Confidence: Ready", new Color(0x2A, 0x2F, 0x3A), null);

        leftPanel.add(brandLabel);
        leftPanel.add(statusMarkBadge);
        leftPanel.add(confidenceBadge);

        // Center: Inspected URL preview
        urlPreviewLabel = new JLabel("Web & Clipboard Protection Active");
        urlPreviewLabel.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        urlPreviewLabel.setForeground(new Color(0xB0, 0xB8, 0xC4));

        // Right: Auto-Scan & Badge toggles
        JPanel rightPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        rightPanel.setOpaque(false);

        toggleAutoScanBtn = createHeaderButton("Protection: ON", new Color(0x1B, 0x5E, 0x20), Color.WHITE, new VectorIcon(VectorIcon.Type.SHIELD, 12, Color.WHITE));
        toggleAutoScanBtn.setFont(new Font("Segoe UI", Font.BOLD, 11));
        toggleAutoScanBtn.addActionListener(e -> {
            isMonitoring = !isMonitoring;
            setMonitoringState(isMonitoring);
            if (onToggleMonitoring != null) {
                onToggleMonitoring.accept(isMonitoring);
            }
        });

        toggleBadgeVisibilityBtn = createHeaderButton("Pop-up: ON", new Color(0x2A, 0x2F, 0x3A), new Color(0xD0, 0xD7, 0xDE), null);
        toggleBadgeVisibilityBtn.addActionListener(e -> {
            isBadgeVisible = !isBadgeVisible;
            toggleBadgeVisibilityBtn.setText(isBadgeVisible ? "Pop-up: ON" : "Pop-up: OFF");
            if (onToggleBadgeVisibility != null) {
                onToggleBadgeVisibility.accept(isBadgeVisible);
            }
        });

        toggleProxyBtn = createHeaderButton("Web Proxy: OFF", new Color(0x2A, 0x2F, 0x3A), new Color(0xD0, 0xD7, 0xDE), null);
        toggleProxyBtn.setToolTipText("Start/Stop local Java Browser Protection Proxy on 127.0.0.1:8888");
        toggleProxyBtn.addActionListener(e -> {
            isProxyActive = !isProxyActive;
            setProxyState(isProxyActive);
            if (onToggleProxy != null) {
                onToggleProxy.accept(isProxyActive);
            }
        });

        rightPanel.add(toggleProxyBtn);
        rightPanel.add(toggleAutoScanBtn);
        rightPanel.add(toggleBadgeVisibilityBtn);

        add(leftPanel, BorderLayout.WEST);
        add(urlPreviewLabel, BorderLayout.CENTER);
        add(rightPanel, BorderLayout.EAST);
    }

    private JButton createHeaderButton(String text, Color bg, Color fg, Icon icon) {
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
        btn.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        btn.setBackground(bg);
        btn.setForeground(fg);
        if (icon != null) {
            btn.setIcon(icon);
            btn.setIconTextGap(6);
        }
        btn.setOpaque(false);
        btn.setContentAreaFilled(false);
        btn.setBorder(new EmptyBorder(6, 12, 6, 12));
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return btn;
    }

    private JLabel createPillBadge(String text, Color bg, Icon icon) {
        JLabel badge = new JLabel(text) {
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
        badge.setOpaque(false);
        badge.setBackground(bg);
        badge.setForeground(Color.WHITE);
        if (icon != null) {
            badge.setIcon(icon);
            badge.setIconTextGap(6);
        }
        badge.setFont(new Font("Segoe UI", Font.BOLD, 11));
        badge.setBorder(new EmptyBorder(5, 10, 5, 10));
        return badge;
    }

    public void setProxyState(boolean active) {
        this.isProxyActive = active;
        if (active) {
            toggleProxyBtn.setText("Web Proxy: ON (8888)");
            toggleProxyBtn.setBackground(new Color(0x0D, 0x47, 0xA1));
            toggleProxyBtn.setForeground(Color.WHITE);
        } else {
            toggleProxyBtn.setText("Web Proxy: OFF");
            toggleProxyBtn.setBackground(new Color(0x2A, 0x2F, 0x3A));
            toggleProxyBtn.setForeground(new Color(0xD0, 0xD7, 0xDE));
        }
        repaint();
    }

    public void setMonitoringState(boolean monitoring) {
        this.isMonitoring = monitoring;
        if (!monitoring) {
            toggleAutoScanBtn.setText("Protection: PAUSED");
            toggleAutoScanBtn.setIcon(new VectorIcon(VectorIcon.Type.PAUSE, 11, Color.WHITE));
            toggleAutoScanBtn.setBackground(new Color(0x45, 0x5A, 0x64));
            statusMarkBadge.setText("PAUSED");
            statusMarkBadge.setIcon(new VectorIcon(VectorIcon.Type.PAUSE, 11, Color.WHITE));
            statusMarkBadge.setBackground(new Color(0x45, 0x5A, 0x64));
        } else {
            toggleAutoScanBtn.setText("Protection: ON");
            toggleAutoScanBtn.setIcon(new VectorIcon(VectorIcon.Type.SHIELD, 11, Color.WHITE));
            toggleAutoScanBtn.setBackground(new Color(0x1B, 0x5E, 0x20));
            statusMarkBadge.setText("PROTECTED");
            statusMarkBadge.setIcon(new VectorIcon(VectorIcon.Type.SHIELD, 11, Color.WHITE));
            statusMarkBadge.setBackground(new Color(0x1B, 0x5E, 0x20));
        }
        repaint();
    }

    public void updateStatus(ScanResult result) {
        if (result == null) return;

        ThreatStatus status = result.getStatusMark();
        Color statusBg = Color.decode(status.getHexColor());

        statusMarkBadge.setText(status.getLabel());
        statusMarkBadge.setBackground(statusBg);

        switch (status) {
            case SAFE -> statusMarkBadge.setIcon(new VectorIcon(VectorIcon.Type.CHECK, 12, Color.WHITE));
            case SUSPICIOUS -> statusMarkBadge.setIcon(new VectorIcon(VectorIcon.Type.ALERT, 12, Color.WHITE));
            case PHISHING -> statusMarkBadge.setIcon(new VectorIcon(VectorIcon.Type.CROSS, 12, Color.WHITE));
        }

        confidenceBadge.setText(result.getConfidenceMeaningLabel());
        confidenceBadge.setBackground(statusBg.darker());

        String url = result.getUrl();
        if (url != null && url.length() > 48) {
            url = url.substring(0, 45) + "...";
        }
        urlPreviewLabel.setText((url != null ? url : "N/A") + "  •  Scans: " + ScanResult.getTotalScansInSession());

        repaint();
    }
}
