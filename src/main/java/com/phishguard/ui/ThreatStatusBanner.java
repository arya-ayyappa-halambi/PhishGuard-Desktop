package com.phishguard.ui;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ThreatStatus;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.util.function.Consumer;

/**
 * Top banner component displaying high-contrast real-time threat verdict, visual marks,
 * confidence gauges, active detection engine telemetry badges, and Start/Stop Auto-Scan controls.
 */
public class ThreatStatusBanner extends JPanel {

    private final JLabel statusMarkLabel;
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

        setLayout(new BorderLayout(15, 0));
        setOpaque(true);
        setBackground(new Color(0x21, 0x25, 0x29)); // Sleek dark slate
        setBorder(new EmptyBorder(10, 18, 10, 18));

        // Left section: Visual Status Mark Pill & Badges
        JPanel leftPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        leftPanel.setOpaque(false);

        statusMarkLabel = new JLabel("🛡 SYSTEM READY") {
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
        statusMarkLabel.setOpaque(false);
        statusMarkLabel.setBackground(new Color(0x37, 0x47, 0x4F));
        statusMarkLabel.setForeground(Color.WHITE);
        statusMarkLabel.setFont(new Font("Segoe UI", Font.BOLD, 14));
        statusMarkLabel.setBorder(new EmptyBorder(6, 12, 6, 12));

        confidenceBadge = createBadge("RISK: --", new Color(0x45, 0x5A, 0x64));
        engineBadge = createBadge("ENGINE: STANDBY", new Color(0x54, 0x6E, 0x7A));

        leftPanel.add(statusMarkLabel);
        leftPanel.add(confidenceBadge);
        leftPanel.add(engineBadge);

        // Center section: Scanned URL preview & session tally
        JPanel centerPanel = new JPanel(new GridLayout(2, 1, 0, 2));
        centerPanel.setOpaque(false);

        urlPreviewLabel = new JLabel("Awaiting link inspection or clipboard stream...");
        urlPreviewLabel.setFont(new Font("Segoe UI", Font.ITALIC, 12));
        urlPreviewLabel.setForeground(new Color(0xCF, 0xD8, 0xDC));

        sessionCounterLabel = new JLabel("Scans In Current Session: 0");
        sessionCounterLabel.setFont(new Font("Segoe UI", Font.BOLD, 11));
        sessionCounterLabel.setForeground(new Color(0x90, 0xA4, 0xAE));

        centerPanel.add(urlPreviewLabel);
        centerPanel.add(sessionCounterLabel);

        // Right section: Start / Stop Auto-Scan and Badge Toggle
        JPanel rightPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 2));
        rightPanel.setOpaque(false);

        toggleAutoScanBtn = new JButton("⏹ Stop Auto-Scan");
        toggleAutoScanBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        toggleAutoScanBtn.setBackground(new Color(0xC6, 0x28, 0x28));
        toggleAutoScanBtn.setForeground(Color.BLACK);
        toggleAutoScanBtn.setFocusPainted(false);
        toggleAutoScanBtn.addActionListener(e -> {
            isMonitoring = !isMonitoring;
            setMonitoringState(isMonitoring);
            if (onToggleMonitoring != null) {
                onToggleMonitoring.accept(isMonitoring);
            }
        });

        toggleBadgeVisibilityBtn = new JButton("Badge: ON");
        toggleBadgeVisibilityBtn.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        toggleBadgeVisibilityBtn.setFocusPainted(false);
        toggleBadgeVisibilityBtn.addActionListener(e -> {
            isBadgeVisible = !isBadgeVisible;
            toggleBadgeVisibilityBtn.setText(isBadgeVisible ? "Badge: ON" : "Badge: OFF");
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

    private JLabel createBadge(String text, Color bg) {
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
        badge.setFont(new Font("Segoe UI", Font.BOLD, 11));
        badge.setBorder(new EmptyBorder(4, 9, 4, 9));
        return badge;
    }

    public void setMonitoringState(boolean monitoring) {
        this.isMonitoring = monitoring;
        if (!monitoring) {
            toggleAutoScanBtn.setText("▶ Start Auto-Scan");
            toggleAutoScanBtn.setBackground(new Color(0x2E, 0x7D, 0x32)); // Green to resume
            statusMarkLabel.setText("⏸ AUTO-SCAN PAUSED");
            statusMarkLabel.setBackground(new Color(0x45, 0x5A, 0x64)); // Neutral slate gray
            confidenceBadge.setText("RISK: PAUSED");
            confidenceBadge.setBackground(new Color(0x37, 0x47, 0x4F));
        } else {
            toggleAutoScanBtn.setText("⏹ Stop Auto-Scan");
            toggleAutoScanBtn.setBackground(new Color(0xC6, 0x28, 0x28)); // Red to stop
            statusMarkLabel.setText("🛡 MONITORING LIVE");
            statusMarkLabel.setBackground(new Color(0x1B, 0x5E, 0x20));
            confidenceBadge.setText("RISK: ACTIVE");
            confidenceBadge.setBackground(new Color(0x2E, 0x7D, 0x32));
        }
        repaint();
    }

    public void updateStatus(ScanResult result) {
        if (result == null) return;

        ThreatStatus status = result.getStatusMark();
        Color statusBg = Color.decode(status.getHexColor());

        statusMarkLabel.setText(status.getLabel());
        statusMarkLabel.setBackground(statusBg);

        confidenceBadge.setText(String.format("RISK: %.1f%%", result.getRiskScore() * 100.0));
        confidenceBadge.setBackground(statusBg.darker());

        engineBadge.setText("ENGINE: " + result.getDetectionEngine());
        engineBadge.setBackground(new Color(0x37, 0x47, 0x4F));

        String url = result.getUrl();
        if (url != null && url.length() > 60) {
            url = url.substring(0, 57) + "...";
        }
        urlPreviewLabel.setText("Inspected: " + (url != null ? url : "N/A"));
        sessionCounterLabel.setText("Scans In Current Session: " + ScanResult.getTotalScansInSession());

        repaint();
    }
}
