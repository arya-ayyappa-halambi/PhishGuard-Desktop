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
 * Tab 1 — Enterprise Cyber Triage Console:
 * Features modern card elevation, rounded inputs, high-contrast action buttons,
 * 12-feature telemetry status tiles with color tags, explainable forensics, and presets.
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
    private JButton analyzeBtn;
    private JButton pasteBtn;
    private JButton pasteAndAnalyzeBtn;

    // Explainable indicators list
    private DefaultListModel<String> indicatorsListModel;
    private JList<String> indicatorsList;

    // 12 Lexical telemetry readout labels and cards
    private final JLabel[] telemetryValLabels = new JLabel[12];
    private final JPanel[] telemetryCards = new JPanel[12];

    public ThreatScannerPanel(HybridThreatEngine engine,
                              Consumer<ScanResult> onResultScanned,
                              Consumer<User> onRoleChanged) {
        this.engine = engine;
        this.onResultScanned = onResultScanned;
        this.onRoleChanged = onRoleChanged;

        setLayout(new BorderLayout(14, 14));
        setBorder(new EmptyBorder(16, 20, 16, 20));
        setBackground(new Color(0xF4, 0xF6, 0xF9)); // Clean enterprise light-gray background

        // 1. Top Configuration Ribbon
        JPanel ribbon = createTopRibbon();
        add(ribbon, BorderLayout.NORTH);

        // 2. Center Panel: Input Card + Forensic Analytics Grid
        JPanel centerPanel = new JPanel(new BorderLayout(0, 14));
        centerPanel.setOpaque(false);

        JPanel inputCard = createInputCard();
        centerPanel.add(inputCard, BorderLayout.NORTH);

        JPanel forensicSplit = createForensicSplit();
        centerPanel.add(forensicSplit, BorderLayout.CENTER);

        add(centerPanel, BorderLayout.CENTER);
    }

    private JPanel createTopRibbon() {
        JPanel ribbon = new JPanel(new BorderLayout(10, 0));
        ribbon.setOpaque(false);

        // Mode Radio buttons with clean styling
        JPanel leftRibbon = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 0));
        leftRibbon.setOpaque(false);

        JLabel modeLabel = new JLabel("SUBMISSION MODE:");
        modeLabel.setFont(new Font("Segoe UI", Font.BOLD, 11));
        modeLabel.setForeground(new Color(0x37, 0x47, 0x4F));
        leftRibbon.add(modeLabel);

        singleUrlRadio = new JRadioButton("Single URL Link", true);
        singleUrlRadio.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        singleUrlRadio.setOpaque(false);
        singleUrlRadio.setFocusPainted(false);

        messageRadio = new JRadioButton("SMS / Email Text Body");
        messageRadio.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        messageRadio.setOpaque(false);
        messageRadio.setFocusPainted(false);

        ButtonGroup modeGroup = new ButtonGroup();
        modeGroup.add(singleUrlRadio);
        modeGroup.add(messageRadio);

        leftRibbon.add(singleUrlRadio);
        leftRibbon.add(messageRadio);
        ribbon.add(leftRibbon, BorderLayout.WEST);

        // Right side: Sample Links Presets and Operator Identity
        JPanel rightRibbon = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        rightRibbon.setOpaque(false);

        JLabel presetLbl = new JLabel("TEST PRESETS:");
        presetLbl.setFont(new Font("Segoe UI", Font.BOLD, 11));
        presetLbl.setForeground(new Color(0x37, 0x47, 0x4F));
        rightRibbon.add(presetLbl);

        presetDropdown = new JComboBox<>(new String[]{
                "-- Select Test Sample --",
                "PayPal Credential Phish (.xyz)",
                "IP Address Admin Phish (IPv4)",
                "Bank of America Session Phish",
                "Google Legit Search (Safe)",
                "GitHub Repository (Safe)",
                "BMSCE Institutional (Safe)",
                "Urgent Banking SMS Alert"
        });
        presetDropdown.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        presetDropdown.setBackground(Color.WHITE);
        presetDropdown.addActionListener(e -> handlePresetSelection());
        rightRibbon.add(presetDropdown);

        JLabel roleLbl = new JLabel("WORKSPACE IDENTITY:");
        roleLbl.setFont(new Font("Segoe UI", Font.BOLD, 11));
        roleLbl.setForeground(new Color(0x37, 0x47, 0x4F));
        rightRibbon.add(roleLbl);

        roleDropdown = new JComboBox<>(new String[]{"USER (Standard Operator)", "ADMIN (Security Administrator)"});
        roleDropdown.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        roleDropdown.setBackground(Color.WHITE);
        roleDropdown.addActionListener(e -> handleRoleSwitch());
        rightRibbon.add(roleDropdown);

        ribbon.add(rightRibbon, BorderLayout.EAST);
        return ribbon;
    }

    private JPanel createInputCard() {
        JPanel card = new JPanel(new BorderLayout(0, 10)) {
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
        card.setBorder(new EmptyBorder(14, 16, 14, 16));

        // Header line
        JPanel headerPanel = new JPanel(new BorderLayout());
        headerPanel.setOpaque(false);
        JLabel titleLabel = new JLabel("TARGET PAYLOAD INSPECTION WINDOW");
        titleLabel.setFont(new Font("Segoe UI", Font.BOLD, 12));
        titleLabel.setForeground(new Color(0x26, 0x32, 0x38));

        JLabel shortcutHint = new JLabel("Shortcut: ⌘V / Ctrl+V supported  •  Alt+V for 1-Click Check");
        shortcutHint.setFont(new Font("Segoe UI", Font.ITALIC, 11));
        shortcutHint.setForeground(new Color(0x78, 0x90, 0x9C));

        headerPanel.add(titleLabel, BorderLayout.WEST);
        headerPanel.add(shortcutHint, BorderLayout.EAST);
        card.add(headerPanel, BorderLayout.NORTH);

        // Text input area
        inputArea = new JTextArea(3, 50);
        inputArea.setFont(new Font("JetBrains Mono", Font.PLAIN, 13));
        if (inputArea.getFont().getFamily().equals("Dialog")) {
            inputArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        }
        inputArea.setLineWrap(true);
        inputArea.setWrapStyleWord(true);
        inputArea.setBackground(new Color(0xFA, 0xFB, 0xFD));
        inputArea.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC), 1),
                new EmptyBorder(8, 10, 8, 10)
        ));
        inputArea.setText("https://paypal-login-security.account-update.xyz/verify-account");

        configureClipboardKeyBindings(inputArea);
        attachContextMenu(inputArea);

        card.add(new JScrollPane(inputArea), BorderLayout.CENTER);

        // Modern Button Row
        JPanel actionRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 4));
        actionRow.setOpaque(false);

        JButton clearBtn = createStyledButton("Clear", new Color(0x78, 0x90, 0x9C), Color.WHITE);
        clearBtn.addActionListener(e -> inputArea.setText(""));
        actionRow.add(clearBtn);

        pasteBtn = createStyledButton("📋 Paste Clipboard", new Color(0x45, 0x5A, 0x64), Color.WHITE);
        pasteBtn.addActionListener(e -> pasteFromClipboard());
        actionRow.add(pasteBtn);

        pasteAndAnalyzeBtn = createStyledButton("⚡ 1-Click Paste & Check", new Color(0x00, 0x89, 0x7B), Color.WHITE);
        pasteAndAnalyzeBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        pasteAndAnalyzeBtn.addActionListener(e -> {
            pasteFromClipboard();
            executeAnalysis();
        });
        actionRow.add(pasteAndAnalyzeBtn);

        analyzeBtn = createStyledButton("Analyze Threat", new Color(0x0D, 0x47, 0xA1), Color.WHITE);
        analyzeBtn.setFont(new Font("Segoe UI", Font.BOLD, 13));
        analyzeBtn.setPreferredSize(new Dimension(145, 34));
        analyzeBtn.addActionListener(e -> executeAnalysis());
        actionRow.add(analyzeBtn);

        card.add(actionRow, BorderLayout.SOUTH);
        return card;
    }

    private JPanel createForensicSplit() {
        JPanel split = new JPanel(new GridLayout(1, 2, 14, 0));
        split.setOpaque(false);

        // Left Box: Explainable Risk Indicators Card
        JPanel indicatorsCard = new JPanel(new BorderLayout(0, 10)) {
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
        indicatorsCard.setOpaque(false);
        indicatorsCard.setBorder(new EmptyBorder(14, 16, 14, 16));

        JLabel indHeader = new JLabel("TOP THREAT & RISK INDICATORS");
        indHeader.setFont(new Font("Segoe UI", Font.BOLD, 12));
        indHeader.setForeground(new Color(0x26, 0x32, 0x38));
        indicatorsCard.add(indHeader, BorderLayout.NORTH);

        indicatorsListModel = new DefaultListModel<>();
        indicatorsListModel.addElement("• System ready. Click '⚡ 1-Click Paste & Check' or select a preset link.");
        indicatorsList = new JList<>(indicatorsListModel);
        indicatorsList.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        indicatorsList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        indicatorsList.setBackground(new Color(0xFA, 0xFB, 0xFD));
        indicatorsList.setBorder(new EmptyBorder(6, 8, 6, 8));

        indicatorsCard.add(new JScrollPane(indicatorsList), BorderLayout.CENTER);
        split.add(indicatorsCard);

        // Right Box: 12-Feature Lexical Telemetry Tiles
        JPanel telemetryCard = createTelemetryCard();
        split.add(telemetryCard);

        return split;
    }

    private JPanel createTelemetryCard() {
        JPanel card = new JPanel(new BorderLayout(0, 10)) {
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
        card.setBorder(new EmptyBorder(14, 16, 14, 16));

        JLabel tileHeader = new JLabel("12-FEATURE LEXICAL TELEMETRY TILES");
        tileHeader.setFont(new Font("Segoe UI", Font.BOLD, 12));
        tileHeader.setForeground(new Color(0x26, 0x32, 0x38));
        card.add(tileHeader, BorderLayout.NORTH);

        JPanel grid = new JPanel(new GridLayout(3, 4, 8, 8));
        grid.setOpaque(false);

        String[] titles = {
                "NumDots", "SubdomainDepth", "PathDepth", "UrlLength",
                "NumHyphens", "HostHyphens", "AtSymbol (@)", "TildeSymbol (~)",
                "Underscores", "HexPercents (%)", "QueryParams", "Direct IPv4"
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
            p.setBorder(new EmptyBorder(6, 8, 6, 8));

            JLabel title = new JLabel(titles[i]);
            title.setFont(new Font("Segoe UI", Font.PLAIN, 10));
            title.setForeground(new Color(0x78, 0x90, 0x9C));

            JLabel val = new JLabel("0");
            val.setFont(new Font("Segoe UI", Font.BOLD, 14));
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

    private void configureClipboardKeyBindings(JTextArea area) {
        InputMap inputMap = area.getInputMap(JComponent.WHEN_FOCUSED);
        ActionMap actionMap = area.getActionMap();

        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_V, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.pasteAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_C, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.copyAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_X, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.cutAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_A, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.selectAllAction);

        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_V, ActionEvent.CTRL_MASK), DefaultEditorKit.pasteAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_C, ActionEvent.CTRL_MASK), DefaultEditorKit.copyAction);
    }

    private void attachContextMenu(JTextArea area) {
        JPopupMenu popup = new JPopupMenu();

        JMenuItem pasteItem = new JMenuItem("Paste (⌘V)");
        pasteItem.addActionListener(e -> pasteFromClipboard());
        popup.add(pasteItem);

        JMenuItem copyItem = new JMenuItem("Copy (⌘C)");
        copyItem.addActionListener(e -> area.copy());
        popup.add(copyItem);

        JMenuItem cutItem = new JMenuItem("Cut (⌘X)");
        cutItem.addActionListener(e -> area.cut());
        popup.add(cutItem);

        popup.addSeparator();

        JMenuItem clearItem = new JMenuItem("Clear");
        clearItem.addActionListener(e -> area.setText(""));
        popup.add(clearItem);

        area.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                showPopup(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                showPopup(e);
            }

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
        User user;
        if (idx == 1) {
            user = new AdminUser(2, "admin_operator", "admin@phishguard.internal");
        } else {
            user = new StandardUser(1, "sec_analyst", "analyst@phishguard.internal");
        }
        if (onRoleChanged != null) {
            onRoleChanged.accept(user);
        }
    }

    public void executeAnalysis() {
        String raw = inputArea.getText();
        if (raw == null || raw.trim().isEmpty()) {
            JOptionPane.showMessageDialog(this, "Please enter a URL or message to analyze, or click '⚡ 1-Click Paste & Check'.", "Input Validation", JOptionPane.WARNING_MESSAGE);
            return;
        }

        ScannableItem item;
        if (singleUrlRadio.isSelected()) {
            item = new UrlSubmission(raw, ScanSource.MANUAL);
        } else {
            item = new MessageSubmission(raw, ScanSource.MANUAL);
        }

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
            // Highlight dangerous telemetry anomalies
            if ((i == 11 && values[i] > 0) || (i == 6 && values[i] > 0) || (i == 5 && values[i] >= 2) || (i == 1 && values[i] >= 3)) {
                telemetryCards[i].setBackground(new Color(0xFF, 0xEB, 0xEE)); // Soft red alert
                telemetryValLabels[i].setForeground(new Color(0xC6, 0x28, 0x28));
            } else {
                telemetryCards[i].setBackground(new Color(0xF8, 0xFA, 0xFC));
                telemetryValLabels[i].setForeground(new Color(0x26, 0x32, 0x38));
            }
        }

        // Update Explainable Risk Indicators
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

    public void setInputText(String text) {
        if (inputArea != null && text != null) {
            inputArea.setText(text.trim());
        }
    }
}
