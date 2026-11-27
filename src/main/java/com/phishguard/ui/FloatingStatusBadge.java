package com.phishguard.ui;

import com.phishguard.model.ScanResult;
import com.phishguard.model.ThreatStatus;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.util.function.Consumer;

/**
 * High-definition desktop corner status badge with vector icons (zero emojis),
 * clean typography, smooth rounded borders, and direct pause/resume action.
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
        setBackground(new Color(0, 0, 0, 0));

        badgePanel = new JPanel(new BorderLayout(12, 0)) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(getBackground());
                g2.fill(new RoundRectangle2D.Double(0, 0, getWidth(), getHeight(), 16, 16));
                g2.setColor(new Color(255, 255, 255, 45));
                g2.setStroke(new BasicStroke(1.2f));
                g2.draw(new RoundRectangle2D.Double(1, 1, getWidth() - 2, getHeight() - 2, 16, 16));
                g2.dispose();
            }
        };
        badgePanel.setOpaque(false);
        badgePanel.setBorder(new EmptyBorder(10, 16, 10, 16));
        badgePanel.setBackground(new Color(0x1B, 0x5E, 0x20));

        iconLabel = new JLabel();
        iconLabel.setIcon(new VectorIcon(VectorIcon.Type.SHIELD, 24, Color.WHITE));

        JPanel textPanel = new JPanel(new GridLayout(2, 1, 0, 2));
        textPanel.setOpaque(false);

        statusLabel = new JLabel("PHISHGUARD AUTO-SCAN ACTIVE");
        statusLabel.setFont(new Font("Segoe UI", Font.BOLD, 12));
        statusLabel.setForeground(Color.WHITE);

        detailsLabel = new JLabel("Monitoring clipboard streams in real-time...");
        detailsLabel.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        detailsLabel.setForeground(new Color(0xE0, 0xE0, 0xE0));

        textPanel.add(statusLabel);
        textPanel.add(detailsLabel);

        toggleScanBtn = new JButton("Pause") {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(new Color(0, 0, 0, 90));
                g2.fill(new RoundRectangle2D.Double(0, 0, getWidth(), getHeight(), 8, 8));
                g2.setColor(new Color(255, 255, 255, 80));
                g2.draw(new RoundRectangle2D.Double(0, 0, getWidth() - 1, getHeight() - 1, 8, 8));
                g2.dispose();
                super.paintComponent(g);
            }
        };
        toggleScanBtn.setIcon(new VectorIcon(VectorIcon.Type.PAUSE, 10, Color.WHITE));
        toggleScanBtn.setIconTextGap(5);
        toggleScanBtn.setFont(new Font("Segoe UI", Font.BOLD, 11));
        toggleScanBtn.setOpaque(false);
        toggleScanBtn.setContentAreaFilled(false);
        toggleScanBtn.setBorder(new EmptyBorder(4, 10, 4, 10));
        toggleScanBtn.setForeground(Color.WHITE);
        toggleScanBtn.setFocusPainted(false);
        toggleScanBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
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
            badgePanel.setBackground(new Color(0x37, 0x47, 0x4F));
            iconLabel.setIcon(new VectorIcon(VectorIcon.Type.PAUSE, 22, Color.WHITE));
            statusLabel.setText("AUTO-SCAN SUSPENDED");
            detailsLabel.setText("Clipboard monitoring is currently paused.");
            toggleScanBtn.setText("Resume");
            toggleScanBtn.setIcon(new VectorIcon(VectorIcon.Type.PLAY, 10, Color.WHITE));
        } else {
            badgePanel.setBackground(new Color(0x1B, 0x5E, 0x20));
            iconLabel.setIcon(new VectorIcon(VectorIcon.Type.SHIELD, 22, Color.WHITE));
            statusLabel.setText("AUTO-SCAN ACTIVE");
            detailsLabel.setText("Listening for copied URLs...");
            toggleScanBtn.setText("Pause");
            toggleScanBtn.setIcon(new VectorIcon(VectorIcon.Type.PAUSE, 10, Color.WHITE));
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
                iconLabel.setIcon(new VectorIcon(VectorIcon.Type.CHECK, 24, Color.WHITE));
                statusLabel.setText("SAFE LINK VERIFIED");
            }
            case SUSPICIOUS -> {
                iconLabel.setIcon(new VectorIcon(VectorIcon.Type.ALERT, 24, Color.WHITE));
                statusLabel.setText("SUSPICIOUS LINK FLAGGED");
            }
            case PHISHING -> {
                iconLabel.setIcon(new VectorIcon(VectorIcon.Type.CROSS, 24, Color.WHITE));
                statusLabel.setText("CRITICAL PHISHING BLOCKED");
            }
        }

        String shortUrl = result.getUrl();
        if (shortUrl.length() > 36) {
            shortUrl = shortUrl.substring(0, 33) + "...";
        }
        detailsLabel.setText(String.format("%s | Confidence: %.1f%%", shortUrl, result.getRiskScore() * 100.0));

        pack();
        positionInBottomRight();
        setVisible(true);

        if (autoDismissTimer != null && autoDismissTimer.isRunning()) {
            autoDismissTimer.stop();
        }
        autoDismissTimer = new Timer(6000, e -> {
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

        int width = Math.max(360, getPreferredSize().width);
        int height = Math.max(58, getPreferredSize().height);

        setSize(width, height);
        setLocation(screenWidth - width - 20, screenHeight - height - 20);
    }
}
