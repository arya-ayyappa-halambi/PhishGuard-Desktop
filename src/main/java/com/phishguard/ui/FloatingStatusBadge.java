package com.phishguard.ui;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ThreatStatus;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.util.function.Consumer;

/**
 * Modern compact always-on-top desktop widget anchored in the bottom-right corner of the screen.
 * Displays immediate visual feedback pills whenever URLs or clipboard items are triaged,
 * with quick "Stop / Resume" toggle button directly on the badge.
 */
public class FloatingStatusBadge extends JWindow {

    private final JLabel iconLabel;
    private final JLabel statusLabel;
    private final JLabel detailsLabel;
    private final JPanel badgePanel;
    private final JButton toggleScanBtn;
    private final Consumer<Boolean> onToggleMonitoring;

    private boolean isMonitoring = true;
    private Timer autoDismissTimer;

    public FloatingStatusBadge(Consumer<Boolean> onToggleMonitoring) {
        this.onToggleMonitoring = onToggleMonitoring;
        setAlwaysOnTop(true);
        setBackground(new Color(0, 0, 0, 0)); // Translucent window canvas

        badgePanel = new JPanel(new BorderLayout(10, 0)) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(getBackground());
                g2.fill(new RoundRectangle2D.Double(0, 0, getWidth(), getHeight(), 16, 16));
                g2.setColor(new Color(255, 255, 255, 60));
                g2.setStroke(new BasicStroke(1.5f));
                g2.draw(new RoundRectangle2D.Double(1, 1, getWidth() - 2, getHeight() - 2, 16, 16));
                g2.dispose();
            }
        };
        badgePanel.setOpaque(false);
        badgePanel.setBorder(new EmptyBorder(8, 14, 8, 14));
        badgePanel.setBackground(new Color(0x1B, 0x5E, 0x20)); // Default safe green

        iconLabel = new JLabel("🛡");
        iconLabel.setFont(new Font("Segoe UI Emoji", Font.PLAIN, 22));
        iconLabel.setForeground(Color.WHITE);

        JPanel textPanel = new JPanel(new GridLayout(2, 1, 0, 2));
        textPanel.setOpaque(false);

        statusLabel = new JLabel("PhishGuard Auto-Scan Active");
        statusLabel.setFont(new Font("Segoe UI", Font.BOLD, 12));
        statusLabel.setForeground(Color.WHITE);

        detailsLabel = new JLabel("Monitoring system clipboard in background...");
        detailsLabel.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        detailsLabel.setForeground(new Color(230, 230, 230));

        textPanel.add(statusLabel);
        textPanel.add(detailsLabel);

        // Quick Stop / Resume toggle button on the badge
        toggleScanBtn = new JButton("⏹ Pause");
        toggleScanBtn.setFont(new Font("Segoe UI", Font.BOLD, 10));
        toggleScanBtn.setFocusPainted(false);
        toggleScanBtn.setBackground(new Color(0, 0, 0, 80));
        toggleScanBtn.setForeground(Color.WHITE);
        toggleScanBtn.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(255, 255, 255, 120), 1),
                new EmptyBorder(3, 8, 3, 8)
        ));
        toggleScanBtn.addActionListener(e -> {
            isMonitoring = !isMonitoring;
            updateMonitoringState(isMonitoring);
            if (onToggleMonitoring != null) {
                onToggleMonitoring.accept(isMonitoring);
            }
        });

        badgePanel.add(iconLabel, BorderLayout.WEST);
        badgePanel.add(textPanel, BorderLayout.CENTER);
        badgePanel.add(toggleScanBtn, BorderLayout.EAST);

        setContentPane(badgePanel);
        pack();
        positionInBottomRight();
    }

    public void updateMonitoringState(boolean monitoring) {
        this.isMonitoring = monitoring;
        if (!monitoring) {
            badgePanel.setBackground(new Color(0x45, 0x5A, 0x64)); // Neutral slate gray
            iconLabel.setText("⏸");
            statusLabel.setText("AUTO-SCAN PAUSED");
            detailsLabel.setText("Clipboard monitoring suspended.");
            toggleScanBtn.setText("▶ Resume");
        } else {
            badgePanel.setBackground(new Color(0x1B, 0x5E, 0x20));
            iconLabel.setText("🛡");
            statusLabel.setText("AUTO-SCAN ACTIVE");
            detailsLabel.setText("Listening for copied links...");
            toggleScanBtn.setText("⏹ Pause");
        }
        pack();
        positionInBottomRight();
        setVisible(true);
    }

    public void displayVerdict(ScanResult result) {
        if (result == null) return;

        ThreatStatus status = result.getStatusMark();
        String colorHex = status.getHexColor();
        badgePanel.setBackground(Color.decode(colorHex));

        switch (status) {
            case SAFE -> {
                iconLabel.setText("✔");
                statusLabel.setText("SAFE LINK DETECTED");
            }
            case SUSPICIOUS -> {
                iconLabel.setText("⚠");
                statusLabel.setText("SUSPICIOUS LINK FLAGGED");
            }
            case PHISHING -> {
                iconLabel.setText("✖");
                statusLabel.setText("CRITICAL PHISHING BLOCKED");
            }
        }

        String shortUrl = result.getUrl();
        if (shortUrl.length() > 34) {
            shortUrl = shortUrl.substring(0, 31) + "...";
        }
        detailsLabel.setText(String.format("%s | Confidence: %.1f%%", shortUrl, result.getRiskScore() * 100.0));

        pack();
        positionInBottomRight();
        setVisible(true);

        if (autoDismissTimer != null && autoDismissTimer.isRunning()) {
            autoDismissTimer.stop();
        }
        autoDismissTimer = new Timer(6000, e -> {
            // Keep visible if paused, or hide after timeout
            if (isMonitoring) {
                setVisible(false);
            }
        });
        autoDismissTimer.setRepeats(false);
        autoDismissTimer.start();
    }

    private void positionInBottomRight() {
        GraphicsEnvironment ge = GraphicsEnvironment.getLocalGraphicsEnvironment();
        GraphicsConfiguration gc = ge.getDefaultScreenDevice().getDefaultConfiguration();
        Rectangle bounds = gc.getBounds();
        Insets insets = Toolkit.getDefaultToolkit().getScreenInsets(gc);

        int screenWidth = bounds.width - insets.right;
        int screenHeight = bounds.height - insets.bottom;

        int width = Math.max(340, getPreferredSize().width);
        int height = Math.max(55, getPreferredSize().height);

        setSize(width, height);
        setLocation(screenWidth - width - 20, screenHeight - height - 20);
    }
}
