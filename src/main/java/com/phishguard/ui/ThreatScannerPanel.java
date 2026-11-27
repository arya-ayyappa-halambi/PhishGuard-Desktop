package com.phishguard.ui;

import com.phishguard.exception.InvalidUrlException;
import com.phishguard.model.*;
import com.phishguard.service.HybridThreatEngine;
import com.phishguard.util.UrlFeatureExtractor;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import javax.swing.text.DefaultEditorKit;
import java.awt.*;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.DataFlavor;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.function.Consumer;

/**
 * Tab 1 — Interactive Threat Scanner:
 * Features:
 * - Native macOS Command+V & Ctrl+V keystroke bindings
 * - Right-click Cut / Copy / Paste context menu
 * - Dedicated "📋 Paste from Clipboard" and "⚡ Paste & Analyze (1-Click)" action buttons
 * - Quick Test Phishing / Safe Presets dropdown for effortless 1-click verification
 * - 12-feature lexical telemetry and explainable indicators breakdown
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

    // 12 Lexical telemetry readout labels
    private final JLabel[] telemetryLabels = new JLabel[12];

    public ThreatScannerPanel(HybridThreatEngine engine,
                              Consumer<ScanResult> onResultScanned,
                              Consumer<User> onRoleChanged) {
        this.engine = engine;
        this.onResultScanned = onResultScanned;
        this.onRoleChanged = onRoleChanged;

        setLayout(new BorderLayout(10, 10));
        setBorder(new EmptyBorder(12, 16, 12, 16));
        setBackground(new Color(0xF8, 0xF9, 0xFA));

        // 1. Top Ribbon: Submission Mode, Quick Preset, and Workspace Role
        JPanel ribbon = new JPanel(new BorderLayout(10, 0));
        ribbon.setOpaque(false);

        JPanel leftRibbon = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        leftRibbon.setOpaque(false);

        JLabel modeLabel = new JLabel("Mode:");
        modeLabel.setFont(new Font("Segoe UI", Font.BOLD, 12));
        leftRibbon.add(modeLabel);

        singleUrlRadio = new JRadioButton("Single URL", true);
        singleUrlRadio.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        singleUrlRadio.setOpaque(false);

        messageRadio = new JRadioButton("SMS / Email Body");
        messageRadio.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        messageRadio.setOpaque(false);

        ButtonGroup modeGroup = new ButtonGroup();
        modeGroup.add(singleUrlRadio);
        modeGroup.add(messageRadio);

        leftRibbon.add(singleUrlRadio);
        leftRibbon.add(messageRadio);
        ribbon.add(leftRibbon, BorderLayout.WEST);

        // Right Ribbon: Sample Presets & Workspace Identity
        JPanel rightRibbon = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        rightRibbon.setOpaque(false);

        JLabel presetLbl = new JLabel("Sample Links:");
        presetLbl.setFont(new Font("Segoe UI", Font.BOLD, 11));
        rightRibbon.add(presetLbl);

        presetDropdown = new JComboBox<>(new String[]{
                "-- Load Preset URL --",
                "PayPal Credential Phish (.xyz)",
                "IP Address Admin Phish (IPv4)",
                "Bank of America Session Phish",
                "Google Legit Search (Safe)",
                "GitHub Portal (Safe)",
                "BMSCE Institutional (Safe)",
                "SMS Alert Trap Message"
        });
        presetDropdown.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        presetDropdown.addActionListener(e -> handlePresetSelection());
        rightRibbon.add(presetDropdown);

        JLabel roleLbl = new JLabel("Identity:");
        roleLbl.setFont(new Font("Segoe UI", Font.BOLD, 11));
        rightRibbon.add(roleLbl);

        roleDropdown = new JComboBox<>(new String[]{"USER (Operator)", "ADMIN (Administrator)"});
        roleDropdown.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        roleDropdown.addActionListener(e -> handleRoleSwitch());
        rightRibbon.add(roleDropdown);

        ribbon.add(rightRibbon, BorderLayout.EAST);
        add(ribbon, BorderLayout.NORTH);

        // 2. Center Panel: Input Area with Quick Paste Actions & Forensic Split
        JPanel centerPanel = new JPanel(new BorderLayout(0, 10));
        centerPanel.setOpaque(false);

        JPanel inputCard = new JPanel(new BorderLayout(0, 6));
        inputCard.setBackground(Color.WHITE);
        inputCard.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder(BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC)), "Target Payload Inspection Window (Cmd+V / Ctrl+V Supported)", TitledBorder.LEFT, TitledBorder.TOP, new Font("Segoe UI", Font.BOLD, 12)),
                new EmptyBorder(8, 8, 8, 8)
        ));

        inputArea = new JTextArea(3, 50);
        inputArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        inputArea.setLineWrap(true);
        inputArea.setWrapStyleWord(true);
        inputArea.setText("https://paypal-login-security.account-update.xyz/verify-account");

        // Enable macOS Command+V and standard Ctrl+V clipboard keybindings
        configureClipboardKeyBindings(inputArea);
        attachContextMenu(inputArea);

        inputCard.add(new JScrollPane(inputArea), BorderLayout.CENTER);

        // Action Toolbar with 1-Click Paste & Analyze Buttons
        JPanel actionRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 4));
        actionRow.setOpaque(false);

        JButton clearBtn = new JButton("Clear");
        clearBtn.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        clearBtn.addActionListener(e -> inputArea.setText(""));
        actionRow.add(clearBtn);

        pasteBtn = new JButton("📋 Paste from Clipboard");
        pasteBtn.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        pasteBtn.setToolTipText("Paste system clipboard content into inspection window");
        pasteBtn.addActionListener(e -> pasteFromClipboard());
        actionRow.add(pasteBtn);

        pasteAndAnalyzeBtn = new JButton("⚡ 1-Click Paste & Check");
        pasteAndAnalyzeBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        pasteAndAnalyzeBtn.setBackground(new Color(0x00, 0x89, 0x7B));
        pasteAndAnalyzeBtn.setForeground(Color.BLACK);
        pasteAndAnalyzeBtn.setToolTipText("Immediately paste system clipboard content and run threat triage");
        pasteAndAnalyzeBtn.addActionListener(e -> {
            pasteFromClipboard();
            executeAnalysis();
        });
        actionRow.add(pasteAndAnalyzeBtn);

        analyzeBtn = new JButton("Analyze Threat");
        analyzeBtn.setFont(new Font("Segoe UI", Font.BOLD, 13));
        analyzeBtn.setBackground(new Color(0x0D, 0x47, 0xA1));
        analyzeBtn.setForeground(Color.BLACK);
        analyzeBtn.setPreferredSize(new Dimension(140, 32));
        analyzeBtn.addActionListener(e -> executeAnalysis());
        actionRow.add(analyzeBtn);

        inputCard.add(actionRow, BorderLayout.SOUTH);
        centerPanel.add(inputCard, BorderLayout.NORTH);

        // 3. Bottom Split: Left = Human-Readable Threat Indicators, Right = 12-Feature Telemetry
        JPanel forensicSplit = new JPanel(new GridLayout(1, 2, 10, 0));
        forensicSplit.setOpaque(false);

        // Left: Explainable Indicators
        JPanel indicatorsCard = new JPanel(new BorderLayout(0, 6));
        indicatorsCard.setBackground(Color.WHITE);
        indicatorsCard.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder(BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC)), "Top Threat & Risk Indicators", TitledBorder.LEFT, TitledBorder.TOP, new Font("Segoe UI", Font.BOLD, 12)),
                new EmptyBorder(8, 8, 8, 8)
        ));

        indicatorsListModel = new DefaultListModel<>();
        indicatorsListModel.addElement("• Ready for analysis. Click '⚡ 1-Click Paste & Check' or 'Analyze Threat'.");
        indicatorsList = new JList<>(indicatorsListModel);
        indicatorsList.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        indicatorsList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        indicatorsCard.add(new JScrollPane(indicatorsList), BorderLayout.CENTER);

        forensicSplit.add(indicatorsCard);

        // Right: 12-Feature Telemetry
        JPanel telemetryCard = createTelemetryCard();
        forensicSplit.add(telemetryCard);

        centerPanel.add(forensicSplit, BorderLayout.CENTER);
        add(centerPanel, BorderLayout.CENTER);
    }

    /**
     * Ensures Command+V (macOS Meta key) and Ctrl+V (Windows/Linux) work natively in JTextArea.
     */
    private void configureClipboardKeyBindings(JTextArea area) {
        InputMap inputMap = area.getInputMap(JComponent.WHEN_FOCUSED);
        ActionMap actionMap = area.getActionMap();

        // macOS Meta (Command) + V / C / X / A
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_V, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.pasteAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_C, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.copyAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_X, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.cutAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_A, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), DefaultEditorKit.selectAllAction);

        // Explicit fallback for Windows/Linux Ctrl key
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_V, ActionEvent.CTRL_MASK), DefaultEditorKit.pasteAction);
        inputMap.put(KeyStroke.getKeyStroke(KeyEvent.VK_C, ActionEvent.CTRL_MASK), DefaultEditorKit.copyAction);
    }

    /**
     * Attaches right-click contextual menu with Cut, Copy, Paste, and Clear.
     */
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

    /**
     * Reads directly from the system clipboard and populates the text area.
     */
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

    private JPanel createTelemetryCard() {
        JPanel card = new JPanel(new BorderLayout(0, 6));
        card.setBackground(Color.WHITE);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder(BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC)), "12-Feature Lexical Telemetry Breakdown", TitledBorder.LEFT, TitledBorder.TOP, new Font("Segoe UI", Font.BOLD, 12)),
                new EmptyBorder(8, 8, 8, 8)
        ));

        JPanel grid = new JPanel(new GridLayout(3, 4, 8, 6));
        grid.setOpaque(false);

        String[] titles = {
                "1. NumDots", "2. SubdomainLevel", "3. PathLevel", "4. UrlLength",
                "5. NumDash", "6. NumDashInHostname", "7. AtSymbol (@)", "8. TildeSymbol (~)",
                "9. NumUnderscore", "10. NumPercent (%)", "11. NumQueryParams", "12. Direct IpAddress"
        };

        for (int i = 0; i < 12; i++) {
            JPanel p = new JPanel(new BorderLayout());
            p.setBackground(new Color(0xFA, 0xFA, 0xFA));
            p.setBorder(BorderFactory.createLineBorder(new Color(0xEE, 0xEE, 0xEE)));

            JLabel title = new JLabel(titles[i]);
            title.setFont(new Font("Segoe UI", Font.PLAIN, 10));
            title.setForeground(new Color(0x61, 0x61, 0x61));
            title.setBorder(new EmptyBorder(3, 5, 0, 5));

            JLabel val = new JLabel("--");
            val.setFont(new Font("Segoe UI", Font.BOLD, 12));
            val.setForeground(new Color(0x21, 0x21, 0x21));
            val.setBorder(new EmptyBorder(0, 5, 3, 5));

            p.add(title, BorderLayout.NORTH);
            p.add(val, BorderLayout.SOUTH);
            telemetryLabels[i] = val;
            grid.add(p);
        }

        card.add(grid, BorderLayout.CENTER);
        return card;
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
            JOptionPane.showMessageDialog(this, "Please enter a URL or message to analyze, or click '📋 Paste from Clipboard'.", "Input Validation", JOptionPane.WARNING_MESSAGE);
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
            telemetryLabels[i].setText(String.format("%.0f", values[i]));
            if (i == 11 && values[i] > 0) {
                telemetryLabels[i].setForeground(new Color(0xC6, 0x28, 0x28));
            } else if (i == 6 && values[i] > 0) {
                telemetryLabels[i].setForeground(new Color(0xC6, 0x28, 0x28));
            } else {
                telemetryLabels[i].setForeground(new Color(0x21, 0x21, 0x21));
            }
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

    public void setInputText(String text) {
        if (inputArea != null && text != null) {
            inputArea.setText(text.trim());
        }
    }
}
