package com.phishguard.ui;

import com.phishguard.exception.InvalidUrlException;
import com.phishguard.model.*;
import com.phishguard.service.HybridThreatEngine;
import com.phishguard.util.UrlFeatureExtractor;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.text.DefaultEditorKit;
import java.awt.*;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.DataFlavor;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.RoundRectangle2D;
import java.util.List;
import java.util.function.Consumer;

/**
 * Tab 1 — McAfee Browser Protection inspired Threat Scanner Workspace.
 * Pure Java Swing + Java 2D custom rendering with:
 * - Site Safety & Threat Risk Gauge Card (shows exact confidence meaning: for what & how much)
 * - 3-Layer Protection Check Pills (Blacklist, Cloud Intel, Local ML)
 * - Clean 1-Click Paste & Check workflow
 * - Reasons & 12-Feature Lexical Metrics
 */
public class ThreatScannerPanel extends JPanel {

    private final HybridThreatEngine engine;
    private final Consumer<ScanResult> onResultScanned;
    private final Consumer<User> onRoleChanged;

    private JRadioButton singleUrlRadio;
    private JRadioButton messageRadio;
    private JTextArea inputArea;
    private JComboBox<String> roleDropdown;
    private JComboBox<String> presetDropdown;

    // McAfee-style Site Safety Card components
    private JLabel safetyShieldIcon;
    private JLabel safetyHeadlineLabel;
    private JLabel safetyConfidenceLabel;
    private ThreatGaugeBar riskGaugeBar;
    private JLabel layerBlacklistPill;
    private JLabel layerCloudPill;
    private JLabel layerMlPill;

    private DefaultListModel<String> indicatorsListModel;
    private final JLabel[] telemetryValLabels = new JLabel[12];
    private final JPanel[] telemetryCards = new JPanel[12];

    public ThreatScannerPanel(HybridThreatEngine engine,
                              Consumer<ScanResult> onResultScanned,
                              Consumer<User> onRoleChanged) {
        this.engine = engine;
        this.onResultScanned = onResultScanned;
        this.onRoleChanged = onRoleChanged;

        setLayout(new BorderLayout(0, 12));
        setBorder(new EmptyBorder(14, 18, 14, 18));
        setBackground(new Color(0xF2, 0xF4, 0xF8));

        add(createTopRibbon(), BorderLayout.NORTH);

        JPanel mainStack = new JPanel(new BorderLayout(0, 12));
        mainStack.setOpaque(false);

        JPanel upperStack = new JPanel(new BorderLayout(0, 12));
        upperStack.setOpaque(false);
        upperStack.add(createInputCard(), BorderLayout.NORTH);
        upperStack.add(createSiteSafetyCard(), BorderLayout.CENTER);

        mainStack.add(upperStack, BorderLayout.NORTH);
        mainStack.add(createForensicSplit(), BorderLayout.CENTER);

        add(mainStack, BorderLayout.CENTER);
    }

    private JPanel createTopRibbon() {
        JPanel ribbon = new JPanel(new GridBagLayout());
        ribbon.setOpaque(false);

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(0, 4, 0, 4);

        JPanel leftBox = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        leftBox.setOpaque(false);

        JLabel modeLabel = new JLabel("Mode:");
        modeLabel.setFont(new Font("Segoe UI", Font.BOLD, 12));
        modeLabel.setForeground(new Color(0x37, 0x47, 0x4F));
        leftBox.add(modeLabel);

        singleUrlRadio = new JRadioButton("Single URL", true);
        singleUrlRadio.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        singleUrlRadio.setOpaque(false);
        singleUrlRadio.setFocusPainted(false);

        messageRadio = new JRadioButton("Message Text");
        messageRadio.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        messageRadio.setOpaque(false);
        messageRadio.setFocusPainted(false);

        ButtonGroup modeGroup = new ButtonGroup();
        modeGroup.add(singleUrlRadio);
        modeGroup.add(messageRadio);

        leftBox.add(singleUrlRadio);
        leftBox.add(messageRadio);

        gbc.gridx = 0;
        gbc.weightx = 0.35;
        gbc.anchor = GridBagConstraints.WEST;
        ribbon.add(leftBox, gbc);

        JPanel centerBox = new JPanel(new FlowLayout(FlowLayout.CENTER, 6, 0));
        centerBox.setOpaque(false);

        JLabel presetLbl = new JLabel("Samples:");
        presetLbl.setFont(new Font("Segoe UI", Font.BOLD, 12));
        presetLbl.setForeground(new Color(0x37, 0x47, 0x4F));
        centerBox.add(presetLbl);

        presetDropdown = new JComboBox<>(new String[]{
                "-- Select Sample --",
                "PayPal Phish (.xyz)",
                "IP Address Phish (IPv4)",
                "Bank of America Phish",
                "Google Search (Safe)",
                "GitHub Repo (Safe)",
                "BMSCE Portal (Safe)",
                "SMS Banking Trap"
        });
        presetDropdown.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        presetDropdown.setBackground(Color.WHITE);
        presetDropdown.setPreferredSize(new Dimension(175, 26));
        presetDropdown.addActionListener(e -> handlePresetSelection());
        centerBox.add(presetDropdown);

        gbc.gridx = 1;
        gbc.weightx = 0.35;
        gbc.anchor = GridBagConstraints.CENTER;
        ribbon.add(centerBox, gbc);

        JPanel rightBox = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        rightBox.setOpaque(false);

        JLabel roleLbl = new JLabel("Role:");
        roleLbl.setFont(new Font("Segoe UI", Font.BOLD, 12));
        roleLbl.setForeground(new Color(0x37, 0x47, 0x4F));
        rightBox.add(roleLbl);

        roleDropdown = new JComboBox<>(new String[]{"USER (Operator)", "ADMIN (Admin)"});
        roleDropdown.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        roleDropdown.setBackground(Color.WHITE);
        roleDropdown.setPreferredSize(new Dimension(150, 26));
        roleDropdown.addActionListener(e -> handleRoleSwitch());
        rightBox.add(roleDropdown);

        gbc.gridx = 2;
        gbc.weightx = 0.30;
        gbc.anchor = GridBagConstraints.EAST;
        ribbon.add(rightBox, gbc);

        return ribbon;
    }

    private JPanel createInputCard() {
        JPanel card = createRoundedCard();
        card.setLayout(new BorderLayout(0, 8));
        card.setBorder(new EmptyBorder(12, 16, 12, 16));

        JPanel headerPanel = new JPanel(new BorderLayout());
        headerPanel.setOpaque(false);

        JLabel titleLabel = new JLabel("URL & Message Scanner");
        titleLabel.setFont(new Font("Segoe UI", Font.BOLD, 12));
        titleLabel.setForeground(new Color(0x26, 0x32, 0x38));

        JLabel shortcutHint = new JLabel("Cmd+V / Ctrl+V supported  •  Alt+V for 1-Click Check");
        shortcutHint.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        shortcutHint.setForeground(new Color(0x78, 0x90, 0x9C));

        headerPanel.add(titleLabel, BorderLayout.WEST);
        headerPanel.add(shortcutHint, BorderLayout.EAST);
        card.add(headerPanel, BorderLayout.NORTH);

        inputArea = new JTextArea(2, 50);
        inputArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        inputArea.setLineWrap(true);
        inputArea.setWrapStyleWord(true);
        inputArea.setBackground(new Color(0xFA, 0xFB, 0xFD));
        inputArea.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC), 1),
                new EmptyBorder(7, 10, 7, 10)
        ));
        inputArea.setText("https://www.google.com/search?q=cybersecurity");

        configureClipboardKeyBindings(inputArea);
        attachContextMenu(inputArea);

        card.add(new JScrollPane(inputArea), BorderLayout.CENTER);

        JPanel actionRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 2));
        actionRow.setOpaque(false);

        JButton clearBtn = createStyledButton("Clear", new Color(0x78, 0x90, 0x9C), Color.WHITE, null);
        clearBtn.addActionListener(e -> inputArea.setText(""));
        actionRow.add(clearBtn);

        JButton pasteAndAnalyzeBtn = createStyledButton("Paste & Check", new Color(0x00, 0x79, 0x6B), Color.WHITE, new VectorIcon(VectorIcon.Type.LIGHTNING, 13, Color.WHITE));
        pasteAndAnalyzeBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        pasteAndAnalyzeBtn.addActionListener(e -> {
            pasteFromClipboard();
            executeAnalysis();
        });
        actionRow.add(pasteAndAnalyzeBtn);

        JButton analyzeBtn = createStyledButton("Check Link Safety", new Color(0xC0, 0x18, 0x18), Color.WHITE, new VectorIcon(VectorIcon.Type.SHIELD, 13, Color.WHITE));
        analyzeBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        analyzeBtn.addActionListener(e -> executeAnalysis());
        actionRow.add(analyzeBtn);

        card.add(actionRow, BorderLayout.SOUTH);
        return card;
    }

    /**
     * McAfee WebAdvisor-inspired Site Safety Report Card with Java 2D Risk Gauge Bar
     * and 3-Layer Protection Status Pills.
     */
    private JPanel createSiteSafetyCard() {
        JPanel card = createRoundedCard();
        card.setLayout(new BorderLayout(16, 10));
        card.setBorder(new EmptyBorder(14, 18, 14, 18));

        // Left: Large Shield + Verdict Headline + Confidence Meaning
        JPanel leftSummary = new JPanel(new BorderLayout(12, 0));
        leftSummary.setOpaque(false);

        safetyShieldIcon = new JLabel(new VectorIcon(VectorIcon.Type.SHIELD, 36, new Color(0x1B, 0x5E, 0x20)));
        leftSummary.add(safetyShieldIcon, BorderLayout.WEST);

        JPanel textCol = new JPanel(new GridLayout(2, 1, 0, 2));
        textCol.setOpaque(false);

        safetyHeadlineLabel = new JLabel("Web Protection Ready");
        safetyHeadlineLabel.setFont(new Font("Segoe UI", Font.BOLD, 16));
        safetyHeadlineLabel.setForeground(new Color(0x21, 0x25, 0x29));

        safetyConfidenceLabel = new JLabel("Submit a URL or copy a link to inspect safety confidence");
        safetyConfidenceLabel.setFont(new Font("Segoe UI", Font.BOLD, 12));
        safetyConfidenceLabel.setForeground(new Color(0x54, 0x6E, 0x7A));

        textCol.add(safetyHeadlineLabel);
        textCol.add(safetyConfidenceLabel);
        leftSummary.add(textCol, BorderLayout.CENTER);

        card.add(leftSummary, BorderLayout.WEST);

        // Center: Java 2D Risk Meter Gauge
        JPanel gaugeWrapper = new JPanel(new BorderLayout(0, 4));
        gaugeWrapper.setOpaque(false);
        JLabel gaugeTitle = new JLabel("Threat Risk Meter (0% Safe  —  40% Caution  —  75%+ Phishing)");
        gaugeTitle.setFont(new Font("Segoe UI", Font.PLAIN, 10));
        gaugeTitle.setForeground(new Color(0x60, 0x7D, 0x8B));
        gaugeTitle.setHorizontalAlignment(SwingConstants.CENTER);

        riskGaugeBar = new ThreatGaugeBar();
        gaugeWrapper.add(gaugeTitle, BorderLayout.NORTH);
        gaugeWrapper.add(riskGaugeBar, BorderLayout.CENTER);

        card.add(gaugeWrapper, BorderLayout.CENTER);

        // Right: 3-Layer Protection Checks
        JPanel layersPanel = new JPanel(new GridLayout(3, 1, 0, 4));
        layersPanel.setOpaque(false);

        layerBlacklistPill = createLayerLabel("Blacklist: Standby", new Color(0x54, 0x6E, 0x7A));
        layerCloudPill = createLayerLabel("Cloud Intel: Standby", new Color(0x54, 0x6E, 0x7A));
        layerMlPill = createLayerLabel("ML Engine: Standby", new Color(0x54, 0x6E, 0x7A));

        layersPanel.add(layerBlacklistPill);
        layersPanel.add(layerCloudPill);
        layersPanel.add(layerMlPill);

        card.add(layersPanel, BorderLayout.EAST);

        return card;
    }

    private JLabel createLayerLabel(String text, Color fg) {
        JLabel lbl = new JLabel(text);
        lbl.setFont(new Font("Segoe UI", Font.BOLD, 11));
        lbl.setForeground(fg);
        lbl.setIcon(new VectorIcon(VectorIcon.Type.CHECK, 10, fg));
        lbl.setIconTextGap(6);
        return lbl;
    }

    private JPanel createForensicSplit() {
        JPanel split = new JPanel(new GridLayout(1, 2, 12, 0));
        split.setOpaque(false);

        // Left: Why this verdict was given
        JPanel indicatorsCard = createRoundedCard();
        indicatorsCard.setLayout(new BorderLayout(0, 8));
        indicatorsCard.setBorder(new EmptyBorder(12, 16, 12, 16));

        JLabel indHeader = new JLabel("Why This Verdict? (Security Findings)");
        indHeader.setFont(new Font("Segoe UI", Font.BOLD, 12));
        indHeader.setForeground(new Color(0x26, 0x32, 0x38));
        indicatorsCard.add(indHeader, BorderLayout.NORTH);

        indicatorsListModel = new DefaultListModel<>();
        indicatorsListModel.addElement("• Click 'Paste & Check' or 'Check Link Safety' to inspect any URL.");
        JList<String> indicatorsList = new JList<>(indicatorsListModel);
        indicatorsList.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        indicatorsList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        indicatorsList.setBackground(new Color(0xFA, 0xFB, 0xFD));
        indicatorsList.setBorder(new EmptyBorder(6, 8, 6, 8));

        indicatorsCard.add(new JScrollPane(indicatorsList), BorderLayout.CENTER);
        split.add(indicatorsCard);

        // Right: 12-Feature Lexical Telemetry
        split.add(createTelemetryCard());
        return split;
    }

    private JPanel createTelemetryCard() {
        JPanel card = createRoundedCard();
        card.setLayout(new BorderLayout(0, 8));
        card.setBorder(new EmptyBorder(12, 16, 12, 16));

        JLabel tileHeader = new JLabel("URL Structure Telemetry (12 Core Signals)");
        tileHeader.setFont(new Font("Segoe UI", Font.BOLD, 12));
        tileHeader.setForeground(new Color(0x26, 0x32, 0x38));
        card.add(tileHeader, BorderLayout.NORTH);

        JPanel grid = new JPanel(new GridLayout(3, 4, 8, 8));
        grid.setOpaque(false);

        String[] titles = {
                "Dots", "Subdomains", "Path Depth", "URL Length",
                "Hyphens", "Host Hyphens", "@ in Auth", "Tilde (~)",
                "Underscores", "Hex (%)", "Query Params", "Direct IPv4"
        };

        for (int i = 0; i < 12; i++) {
            JPanel p = new JPanel(new BorderLayout(0, 2)) {
                @Override
                protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setColor(getBackground());
                    g2.fill(new RoundRectangle2D.Double(0, 0, getWidth(), getHeight(), 8, 8));
                    g2.setColor(new Color(0xE0, 0xE0, 0xE0));
                    g2.draw(new RoundRectangle2D.Double(0, 0, getWidth() - 1, getHeight() - 1, 8, 8));
                    g2.dispose();
                }
            };
            p.setOpaque(false);
            p.setBackground(new Color(0xF8, 0xFA, 0xFC));
            p.setBorder(new EmptyBorder(5, 8, 5, 8));

            JLabel title = new JLabel(titles[i]);
            title.setFont(new Font("Segoe UI", Font.PLAIN, 10));
            title.setForeground(new Color(0x78, 0x90, 0x9C));

            JLabel val = new JLabel("0");
            val.setFont(new Font("Segoe UI", Font.BOLD, 13));
            val.setForeground(new Color(0x26, 0x32, 0x38));

            p.add(title, BorderLayout.NORTH);
            p.add(val, BorderLayout.CENTER);

            telemetryCards[i] = p;
            telemetryValLabels[i] = val;
            grid.add(p);
        }

        card.add(grid, BorderLayout.CENTER);
        return card;
    }

    /**
     * Custom Java 2D Risk Gauge Bar showing Safe (Green), Caution (Amber), and Phishing (Crimson) zones
     * with a crisp white needle marker at the exact risk score.
     */
    private static class ThreatGaugeBar extends JComponent {
        private double riskScore = 0.0;

        public ThreatGaugeBar() {
            setPreferredSize(new Dimension(220, 22));
        }

        public void setRiskScore(double riskScore) {
            this.riskScore = Math.max(0.0, Math.min(1.0, riskScore));
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

            int w = getWidth();
            int h = 12;
            int y = (getHeight() - h) / 2;

            // Background rounded track
            g2.setColor(new Color(0xE0, 0xE0, 0xE0));
            g2.fill(new RoundRectangle2D.Double(0, y, w, h, h, h));

            // 3 colored risk zones clipped to rounded track
            Shape oldClip = g2.getClip();
            g2.setClip(new RoundRectangle2D.Double(0, y, w, h, h, h));

            int safeW = (int) (w * 0.40);
            int warnW = (int) (w * 0.35);
            int phishW = w - safeW - warnW;

            g2.setColor(new Color(0x2E, 0x7D, 0x32)); // Safe green (0-40%)
            g2.fillRect(0, y, safeW, h);

            g2.setColor(new Color(0xEF, 0x6C, 0x00)); // Caution amber (40-75%)
            g2.fillRect(safeW, y, warnW, h);

            g2.setColor(new Color(0xC6, 0x28, 0x28)); // Phishing crimson (75-100%)
            g2.fillRect(safeW + warnW, y, phishW, h);

            g2.setClip(oldClip);

            // Draw crisp position needle
            int markerX = (int) Math.round(riskScore * (w - 8)) + 4;
            g2.setColor(Color.WHITE);
            g2.fillOval(markerX - 7, y - 3, 14, h + 6);
            g2.setColor(new Color(0x18, 0x1A, 0x20));
            g2.setStroke(new BasicStroke(2f));
            g2.drawOval(markerX - 7, y - 3, 14, h + 6);

            g2.dispose();
        }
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

    private JButton createStyledButton(String text, Color bg, Color fg, Icon icon) {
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
        if (icon != null) {
            btn.setIcon(icon);
            btn.setIconTextGap(6);
        }
        btn.setOpaque(false);
        btn.setContentAreaFilled(false);
        btn.setBorder(new EmptyBorder(7, 14, 7, 14));
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return btn;
    }

    private void configureClipboardKeyBindings(JTextArea area) {
        InputMap inputMap = area.getInputMap(JComponent.WHEN_FOCUSED);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_V, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.pasteAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_C, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.copyAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_X, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.cutAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_A, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.selectAllAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_V, ActionEvent.CTRL_MASK), DefaultEditorKit.pasteAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_C, ActionEvent.CTRL_MASK), DefaultEditorKit.copyAction);
    }

    private void attachContextMenu(JTextArea area) {
        JPopupMenu popup = new JPopupMenu();

        JMenuItem pasteItem = new JMenuItem("Paste (Cmd+V)");
        pasteItem.addActionListener(e -> pasteFromClipboard());
        popup.add(pasteItem);

        JMenuItem copyItem = new JMenuItem("Copy (Cmd+C)");
        copyItem.addActionListener(e -> area.copy());
        popup.add(copyItem);

        JMenuItem cutItem = new JMenuItem("Cut (Cmd+X)");
        cutItem.addActionListener(e -> area.cut());
        popup.add(cutItem);

        popup.addSeparator();

        JMenuItem clearItem = new JMenuItem("Clear");
        clearItem.addActionListener(e -> area.setText(""));
        popup.add(clearItem);

        area.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) { showPopup(e); }
            @Override
            public void mouseReleased(MouseEvent e) { showPopup(e); }
            private void showPopup(MouseEvent e) {
                if (e.isPopupTrigger()) {
                    popup.show(e.getComponent(), e.getX(), e.getY());
                }
            }
        });
    }

    private void pasteFromClipboard() {
        try {
            Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
            if (clipboard.isDataFlavorAvailable(DataFlavor.stringFlavor)) {
                String text = (String) clipboard.getData(DataFlavor.stringFlavor);
                if (text != null) {
                    inputArea.setText(text.trim());
                    inputArea.requestFocusInWindow();
                }
            }
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not access system clipboard: " + ex.getMessage(), "Clipboard Notice", JOptionPane.WARNING_MESSAGE);
        }
    }

    private void handlePresetSelection() {
        int idx = presetDropdown.getSelectedIndex();
        switch (idx) {
            case 1 -> {
                singleUrlRadio.setSelected(true);
                inputArea.setText("https://paypal-login-security.account-update.xyz/verify-account");
            }
            case 2 -> {
                singleUrlRadio.setSelected(true);
                inputArea.setText("http://192.168.1.1/admin/auth/login.php?user=admin@bank.com");
            }
            case 3 -> {
                singleUrlRadio.setSelected(true);
                inputArea.setText("https://bankofamerica-verify-session.net/secure-login");
            }
            case 4 -> {
                singleUrlRadio.setSelected(true);
                inputArea.setText("https://www.google.com/search?q=cybersecurity+threat+intelligence");
            }
            case 5 -> {
                singleUrlRadio.setSelected(true);
                inputArea.setText("https://github.com/torvalds/linux/blob/master/README.md");
            }
            case 6 -> {
                singleUrlRadio.setSelected(true);
                inputArea.setText("https://www.bmsce.ac.in/academics/departments");
            }
            case 7 -> {
                messageRadio.setSelected(true);
                inputArea.setText("URGENT SECURITY ALERT: Unauthorized transaction on your account. Review details immediately at: https://chase-online-reactivation.biz/account-verify to prevent suspension.");
            }
        }
    }

    private void handleRoleSwitch() {
        int idx = roleDropdown.getSelectedIndex();
        User user = (idx == 1)
                ? new AdminUser(2, "admin_operator", "admin@phishguard.internal")
                : new StandardUser(1, "sec_analyst", "analyst@phishguard.internal");
        if (onRoleChanged != null) {
            onRoleChanged.accept(user);
        }
    }

    public void executeAnalysis() {
        String raw = inputArea.getText();
        if (raw == null || raw.trim().isEmpty()) {
            JOptionPane.showMessageDialog(this, "Please enter a URL or message to analyze, or click 'Paste & Check'.", "Input Validation", JOptionPane.WARNING_MESSAGE);
            return;
        }

        ScannableItem item = singleUrlRadio.isSelected()
                ? new UrlSubmission(raw, ScanSource.MANUAL)
                : new MessageSubmission(raw, ScanSource.MANUAL);

        try {
            ScanResult result = engine.classify(item);
            updateAnalysisDisplay(result);
            if (onResultScanned != null) {
                onResultScanned.accept(result);
            }
        } catch (InvalidUrlException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Invalid Target URL", JOptionPane.ERROR_MESSAGE);
        }
    }

    public void updateAnalysisDisplay(ScanResult result) {
        if (result == null) return;
        String url = result.getUrl();
        UrlFeatureExtractor.LexicalFeatures f = UrlFeatureExtractor.extract(url);
        double[] values = f.toArray();

        for (int i = 0; i < 12; i++) {
            telemetryValLabels[i].setText(String.format("%.0f", values[i]));
            if ((i == 11 && values[i] > 0) || (i == 6 && values[i] > 0) || (i == 5 && values[i] >= 2) || (i == 1 && values[i] >= 3)) {
                telemetryCards[i].setBackground(new Color(0xFF, 0xEB, 0xEE));
                telemetryValLabels[i].setForeground(new Color(0xC6, 0x28, 0x28));
            } else {
                telemetryCards[i].setBackground(new Color(0xF8, 0xFA, 0xFC));
                telemetryValLabels[i].setForeground(new Color(0x26, 0x32, 0x38));
            }
        }

        // Update McAfee-style Site Safety Card
        ThreatStatus status = result.getStatusMark();
        Color statusColor = Color.decode(status.getHexColor());
        riskGaugeBar.setRiskScore(result.getRiskScore());

        switch (status) {
            case SAFE -> {
                safetyShieldIcon.setIcon(new VectorIcon(VectorIcon.Type.CHECK, 36, statusColor));
                safetyHeadlineLabel.setText("This link is SAFE to browse");
            }
            case SUSPICIOUS -> {
                safetyShieldIcon.setIcon(new VectorIcon(VectorIcon.Type.ALERT, 36, statusColor));
                safetyHeadlineLabel.setText("CAUTION: Suspicious characteristics");
            }
            case PHISHING -> {
                safetyShieldIcon.setIcon(new VectorIcon(VectorIcon.Type.CROSS, 36, statusColor));
                safetyHeadlineLabel.setText("DANGEROUS: Phishing Threat Blocked");
            }
        }
        safetyHeadlineLabel.setForeground(statusColor);
        safetyConfidenceLabel.setText(result.getConfidenceMeaningLabel());
        safetyConfidenceLabel.setForeground(new Color(0x37, 0x47, 0x4F));

        // Update 3-Layer Protection Pills
        String engineName = result.getDetectionEngine();
        if ("BLACKLIST".equals(engineName)) {
            setLayerState(layerBlacklistPill, "Blacklist: MATCHED", new Color(0xB7, 0x1C, 0x1C), VectorIcon.Type.CROSS);
            setLayerState(layerCloudPill, "Cloud Intel: Bypassed", new Color(0x78, 0x90, 0x9C), VectorIcon.Type.PAUSE);
            setLayerState(layerMlPill, "ML Engine: Bypassed", new Color(0x78, 0x90, 0x9C), VectorIcon.Type.PAUSE);
        } else if ("CLOUD_API".equals(engineName)) {
            setLayerState(layerBlacklistPill, "Blacklist: CLEAR", new Color(0x1B, 0x5E, 0x20), VectorIcon.Type.CHECK);
            setLayerState(layerCloudPill, "Cloud Intel: " + status.getLabel(), statusColor, VectorIcon.Type.ALERT);
            setLayerState(layerMlPill, "ML Engine: Standby", new Color(0x78, 0x90, 0x9C), VectorIcon.Type.CHECK);
        } else {
            setLayerState(layerBlacklistPill, "Blacklist: CLEAR", new Color(0x1B, 0x5E, 0x20), VectorIcon.Type.CHECK);
            setLayerState(layerCloudPill, "Cloud Intel: CLEAR", new Color(0x1B, 0x5E, 0x20), VectorIcon.Type.CHECK);
            setLayerState(layerMlPill, String.format("ML Engine: %.1f%% %s", result.getVerdictConfidencePercent(), status.getLabel()), statusColor,
                    status == ThreatStatus.SAFE ? VectorIcon.Type.CHECK : (status == ThreatStatus.SUSPICIOUS ? VectorIcon.Type.ALERT : VectorIcon.Type.CROSS));
        }

        indicatorsListModel.clear();
        List<String> indicators = result.getTopRiskIndicators();
        if (indicators != null && !indicators.isEmpty()) {
            for (String ind : indicators) {
                indicatorsListModel.addElement("• " + ind);
            }
        } else {
            indicatorsListModel.addElement("• Standard domain structure evaluated. No anomalous heuristics.");
        }
    }

    private void setLayerState(JLabel lbl, String text, Color color, VectorIcon.Type iconType) {
        lbl.setText(text);
        lbl.setForeground(color);
        lbl.setIcon(new VectorIcon(iconType, 10, color));
    }

    public void setInputText(String text) {
        if (inputArea != null && text != null) {
            inputArea.setText(text.trim());
        }
    }
}
