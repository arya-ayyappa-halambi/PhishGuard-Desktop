package com.phishguard.ui;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ThreatStatus;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.util.function.Consumer;

/**
 * Clean, high-contrast top status banner displaying verdict, risk confidence,
 * active engine, and Start/Stop Auto-Scan controls.
 */
public class ThreatStatusBanner extends JPanel {

    private final JLabel brandLabel;
    private final JLabel statusMarkBadge;
    private final JLabel confidenceBadge;
    private final JLabel engineBadge;
    private final JLabel urlPreviewLabel;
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
        setBackground(new Color(0x13, 0x17, 0x22));
        setBorder(new EmptyBorder(10, 18, 10, 18));

        // Left: Brand + Verdict + Confidence + Engine
        JPanel leftPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        leftPanel.setOpaque(false);

        brandLabel = new JLabel("PHISHGUARD");
        brandLabel.setIcon(new VectorIcon(VectorIcon.Type.SHIELD, 16, new Color(0x64, 0xB5, 0xF6)));
        brandLabel.setIconTextGap(7);
        brandLabel.setFont(new Font("Segoe UI", Font.BOLD, 14));
        brandLabel.setForeground(new Color(0x64, 0xB5, 0xF6));

        statusMarkBadge = createPillBadge("READY", new Color(0x1B, 0x5E, 0x20), new VectorIcon(VectorIcon.Type.CHECK, 12, Color.WHITE));
        confidenceBadge = createPillBadge("RISK: --", new Color(0x26, 0x32, 0x38), null);
        engineBadge = createPillBadge("LOCAL_ML", new Color(0x26, 0x32, 0x38), null);

        leftPanel.add(brandLabel);
        leftPanel.add(statusMarkBadge);
        leftPanel.add(confidenceBadge);
        leftPanel.add(engineBadge);

        // Center: Inspected URL preview
        urlPreviewLabel = new JLabel("Ready to scan URLs or clipboard links");
        urlPreviewLabel.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        urlPreviewLabel.setForeground(new Color(0xB0, 0xBE, 0xC5));

        // Right: Auto-Scan & Badge toggles
        JPanel rightPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        rightPanel.setOpaque(false);

        toggleAutoScanBtn = createHeaderButton("Stop Auto-Scan", new Color(0xB7, 0x1C, 0x1C), Color.WHITE, new VectorIcon(VectorIcon.Type.STOP, 11, Color.WHITE));
        toggleAutoScanBtn.setFont(new Font("Segoe UI", Font.BOLD, 11));
        toggleAutoScanBtn.addActionListener(e -> {
            isMonitoring = !isMonitoring;
            setMonitoringState(isMonitoring);
            if (onToggleMonitoring != null) {
                onToggleMonitoring.accept(isMonitoring);
            }
        });

        toggleBadgeVisibilityBtn = createHeaderButton("Badge: ON", new Color(0x26, 0x32, 0x38), new Color(0xCF, 0xD8, 0xDC), null);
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

    public void setMonitoringState(boolean monitoring) {
        this.isMonitoring = monitoring;
        if (!monitoring) {
            toggleAutoScanBtn.setText("Start Auto-Scan");
            toggleAutoScanBtn.setIcon(new VectorIcon(VectorIcon.Type.PLAY, 11, Color.WHITE));
            toggleAutoScanBtn.setBackground(new Color(0x1B, 0x5E, 0x20));
            statusMarkBadge.setText("PAUSED");
            statusMarkBadge.setIcon(new VectorIcon(VectorIcon.Type.PAUSE, 11, Color.WHITE));
            statusMarkBadge.setBackground(new Color(0x45, 0x5A, 0x64));
        } else {
            toggleAutoScanBtn.setText("Stop Auto-Scan");
            toggleAutoScanBtn.setIcon(new VectorIcon(VectorIcon.Type.STOP, 11, Color.WHITE));
            toggleAutoScanBtn.setBackground(new Color(0xB7, 0x1C, 0x1C));
            statusMarkBadge.setText("ACTIVE");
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

        confidenceBadge.setText(String.format("RISK: %.1f%%", result.getRiskScore() * 100.0));
        confidenceBadge.setBackground(statusBg.darker());

        engineBadge.setText(result.getDetectionEngine());

        String url = result.getUrl();
        if (url != null && url.length() > 55) {
            url = url.substring(0, 52) + "...";
        }
        urlPreviewLabel.setText((url != null ? url : "N/A") + "  (Scans: " + ScanResult.getTotalScansInSession() + ")");

        repaint();
    }
}
