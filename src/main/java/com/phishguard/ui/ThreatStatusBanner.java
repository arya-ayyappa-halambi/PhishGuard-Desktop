package com.phishguard.ui;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ThreatStatus;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.util.function.Consumer;

/**
 * Top executive header banner with dark theme, high-contrast badges,
 * clean typography, and polished Start/Stop controls.
 */
public class ThreatStatusBanner extends JPanel {

    private final JLabel brandLabel;
    private final JLabel statusMarkBadge;
    private final JLabel confidenceBadge;
    private final JLabel engineBadge;
    private final JLabel urlPreviewLabel;
    private final JLabel sessionCounterLabel;
    private final JButton toggleAutoScanBtn;
    private final JButton toggleBadgeVisibilityBtn;

    private boolean isMonitoring = true;
    private boolean isBadgeVisible = true;
    private final Consumer<Boolean> onToggleMonitoring;
    private final Consumer<Boolean> onToggleBadgeVisibility;

    public ThreatStatusBanner(Consumer<Boolean> onToggleMonitoring, Consumer<Boolean> onToggleBadgeVisibility) {
        this.onToggleMonitoring = onToggleMonitoring;
        this.onToggleBadgeVisibility = onToggleBadgeVisibility;

        setLayout(new BorderLayout(16, 0));
        setOpaque(true);
        setBackground(new Color(0x13, 0x17, 0x22)); // Deep midnight cyber navy
        setBorder(new EmptyBorder(12, 20, 12, 20));

        // Left Section: Brand Logo + Status Pill + Risk Meter
        JPanel leftPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 0));
        leftPanel.setOpaque(false);

        brandLabel = new JLabel("🛡 PHISHGUARD");
        brandLabel.setFont(new Font("Segoe UI", Font.BOLD, 15));
        brandLabel.setForeground(new Color(0x64, 0xB5, 0xF6)); // Cyber light blue

        statusMarkBadge = createPillBadge("✔ SYSTEM READY", new Color(0x1B, 0x5E, 0x20));
        confidenceBadge = createPillBadge("RISK: 0.0%", new Color(0x2E, 0x7D, 0x32));
        engineBadge = createPillBadge("ENGINE: LOCAL_ML", new Color(0x26, 0x32, 0x38));

        leftPanel.add(brandLabel);
        leftPanel.add(statusMarkBadge);
        leftPanel.add(confidenceBadge);
        leftPanel.add(engineBadge);

        // Center Section: Scanned URL Preview & Session Tally
        JPanel centerPanel = new JPanel(new GridLayout(2, 1, 0, 3));
        centerPanel.setOpaque(false);

        urlPreviewLabel = new JLabel("Awaiting link inspection or clipboard stream...");
        urlPreviewLabel.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        urlPreviewLabel.setForeground(new Color(0xB0, 0xBE, 0xC5));

        sessionCounterLabel = new JLabel("Inspected Session Records: 0  •  Engine: Active");
        sessionCounterLabel.setFont(new Font("Segoe UI", Font.BOLD, 11));
        sessionCounterLabel.setForeground(new Color(0x78, 0x90, 0x9C));

        centerPanel.add(urlPreviewLabel);
        centerPanel.add(sessionCounterLabel);

        // Right Section: Prominent Control Buttons
        JPanel rightPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        rightPanel.setOpaque(false);

        toggleAutoScanBtn = new JButton("⏹ Stop Auto-Scan") {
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
        toggleAutoScanBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        toggleAutoScanBtn.setBackground(new Color(0xB7, 0x1C, 0x1C)); // Deep crimson red
        toggleAutoScanBtn.setForeground(Color.WHITE);
        toggleAutoScanBtn.setOpaque(false);
        toggleAutoScanBtn.setContentAreaFilled(false);
        toggleAutoScanBtn.setBorder(new EmptyBorder(7, 14, 7, 14));
        toggleAutoScanBtn.setFocusPainted(false);
        toggleAutoScanBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        toggleAutoScanBtn.addActionListener(e -> {
            isMonitoring = !isMonitoring;
            setMonitoringState(isMonitoring);
            if (onToggleMonitoring != null) {
                onToggleMonitoring.accept(isMonitoring);
            }
        });

        toggleBadgeVisibilityBtn = new JButton("Desktop Badge: ON") {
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
        toggleBadgeVisibilityBtn.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        toggleBadgeVisibilityBtn.setBackground(new Color(0x26, 0x32, 0x38));
        toggleBadgeVisibilityBtn.setForeground(new Color(0xCF, 0xD8, 0xDC));
        toggleBadgeVisibilityBtn.setOpaque(false);
        toggleBadgeVisibilityBtn.setContentAreaFilled(false);
        toggleBadgeVisibilityBtn.setBorder(new EmptyBorder(7, 12, 7, 12));
        toggleBadgeVisibilityBtn.setFocusPainted(false);
        toggleBadgeVisibilityBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        toggleBadgeVisibilityBtn.addActionListener(e -> {
            isBadgeVisible = !isBadgeVisible;
            toggleBadgeVisibilityBtn.setText(isBadgeVisible ? "Desktop Badge: ON" : "Desktop Badge: OFF");
            if (onToggleBadgeVisibility != null) {
                onToggleBadgeVisibility.accept(isBadgeVisible);
            }
        });

        rightPanel.add(toggleAutoScanBtn);
        rightPanel.add(toggleBadgeVisibilityBtn);

        add(leftPanel, BorderLayout.WEST);
        add(centerPanel, BorderLayout.CENTER);
        add(rightPanel, BorderLayout.EAST);
    }

    private JLabel createPillBadge(String text, Color bg) {
        JLabel badge = new JLabel(text) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(getBackground());
                g2.fill(new RoundRectangle2D.Double(0, 0, getWidth(), getHeight(), 10, 10));
                g2.dispose();
                super.paintComponent(g);
            }
        };
        badge.setOpaque(false);
        badge.setBackground(bg);
        badge.setForeground(Color.WHITE);
        badge.setFont(new Font("Segoe UI", Font.BOLD, 12));
        badge.setBorder(new EmptyBorder(6, 12, 6, 12));
        return badge;
    }

    public void setMonitoringState(boolean monitoring) {
        this.isMonitoring = monitoring;
        if (!monitoring) {
            toggleAutoScanBtn.setText("▶ Start Auto-Scan");
            toggleAutoScanBtn.setBackground(new Color(0x1B, 0x5E, 0x20));
            statusMarkBadge.setText("⏸ AUTO-SCAN PAUSED");
            statusMarkBadge.setBackground(new Color(0x45, 0x5A, 0x64));
            confidenceBadge.setText("RISK: PAUSED");
            confidenceBadge.setBackground(new Color(0x37, 0x47, 0x4F));
        } else {
            toggleAutoScanBtn.setText("⏹ Stop Auto-Scan");
            toggleAutoScanBtn.setBackground(new Color(0xB7, 0x1C, 0x1C));
            statusMarkBadge.setText("🛡 MONITORING LIVE");
            statusMarkBadge.setBackground(new Color(0x1B, 0x5E, 0x20));
            confidenceBadge.setText("RISK: 0.0%");
            confidenceBadge.setBackground(new Color(0x2E, 0x7D, 0x32));
        }
        repaint();
    }

    public void updateStatus(ScanResult result) {
        if (result == null) return;

        ThreatStatus status = result.getStatusMark();
        Color statusBg = Color.decode(status.getHexColor());

        statusMarkBadge.setText(status.getLabel());
        statusMarkBadge.setBackground(statusBg);

        confidenceBadge.setText(String.format("RISK: %.1f%%", result.getRiskScore() * 100.0));
        confidenceBadge.setBackground(statusBg.darker());

        engineBadge.setText("ENGINE: " + result.getDetectionEngine());

        String url = result.getUrl();
        if (url != null && url.length() > 64) {
            url = url.substring(0, 61) + "...";
        }
        urlPreviewLabel.setText("Last Inspected: " + (url != null ? url : "N/A"));
        sessionCounterLabel.setText("Inspected Session Records: " + ScanResult.getTotalScansInSession() + "  •  Engine: " + result.getDetectionEngine());

        repaint();
    }
}
