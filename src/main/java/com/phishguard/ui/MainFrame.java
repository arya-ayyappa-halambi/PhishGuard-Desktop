package com.phishguard.ui;

import com.phishguard.dao.BlacklistDAO;
import com.phishguard.dao.ScanHistoryDAO;
import com.phishguard.model.ScanResult;
import com.phishguard.model.StandardUser;
import com.phishguard.model.User;
import com.phishguard.service.BatchScanService;
import com.phishguard.service.BrowserProtectionProxy;
import com.phishguard.service.ClipboardWatcherThread;
import com.phishguard.service.HybridThreatEngine;
import com.phishguard.service.LocalApiBridgeServer;

import javax.swing.*;
import javax.swing.text.DefaultEditorKit;
import java.awt.*;

/**
 * Main application window for PhishGuard Desktop.
 * Configured with native macOS menu bar, Command+V clipboard shortcuts,
 * and 1-click per-link threat triage.
 */
public class MainFrame extends JFrame {

    private final HybridThreatEngine engine;
    private final BlacklistDAO blacklistDAO;
    private final ScanHistoryDAO scanHistoryDAO;
    private final BatchScanService batchScanService;
    private final ClipboardWatcherThread clipboardWatcher;
    private final BrowserProtectionProxy browserProxy;
    private final LocalApiBridgeServer extensionBridge;

    private User currentUser;

    private final ThreatStatusBanner statusBanner;
    private final FloatingStatusBadge floatingBadge;
    private final ThreatScannerPanel scannerPanel;
    private final AuditLogPanel auditPanel;
    private final BlacklistManagementPanel blacklistPanel;
    private final SafeBrowserPanel safeBrowserPanel;

    public MainFrame() {
        super("PhishGuard Desktop — Phishing URL & Scam Message Triage System");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1020, 720);
        setMinimumSize(new Dimension(940, 640));
        setLocationRelativeTo(null);

        this.blacklistDAO = new BlacklistDAO();
        this.scanHistoryDAO = new ScanHistoryDAO();
        this.engine = new HybridThreatEngine(blacklistDAO, scanHistoryDAO);
        this.batchScanService = new BatchScanService(engine);
        this.currentUser = new StandardUser(1, "sec_analyst", "analyst@phishguard.internal");

        setupNativeMenuBar();

        setLayout(new BorderLayout());

        // 1. Desktop Badge & Banner with bi-directional Start/Stop sync
        floatingBadge = new FloatingStatusBadge(this::handleToggleMonitoring);
        statusBanner = new ThreatStatusBanner(this::handleToggleMonitoring, this::handleToggleBadgeVisibility);
        add(statusBanner, BorderLayout.NORTH);

        // 2. Tabbed Workspace
        JTabbedPane tabbedPane = new JTabbedPane();
        tabbedPane.setFont(new Font("Segoe UI", Font.BOLD, 12));

        // Tab 1: Threat Scanner
        scannerPanel = new ThreatScannerPanel(engine, this::handleNewScanResult, this::handleRoleChange);
        tabbedPane.addTab("Threat Scanner", scannerPanel);

        // Tab 2: Threat Audit Log
        auditPanel = new AuditLogPanel(scanHistoryDAO, batchScanService);
        tabbedPane.addTab("Threat Audit Log", auditPanel);

        // Tab 3: Domain Blacklist & Batch Scanner
        blacklistPanel = new BlacklistManagementPanel(
                blacklistDAO,
                batchScanService,
                currentUser,
                this::handleNewScanResult,
                auditPanel::refreshAuditTable
        );
        tabbedPane.addTab("Blacklist & Batch Scanner", blacklistPanel);

        // Tab 4: Safe Browser & Link Guard (100% Java)
        safeBrowserPanel = new SafeBrowserPanel(engine, this::handleNewScanResult, this::handleToggleProxy);
        tabbedPane.addTab("Safe Browser & Link Guard", safeBrowserPanel);

        add(tabbedPane, BorderLayout.CENTER);

        // 3. Initialize Background Clipboard Monitor & Pure-Java Browser Proxy
        clipboardWatcher = new ClipboardWatcherThread(engine, this::handleNewScanResult);
        clipboardWatcher.startMonitoring();

        browserProxy = new BrowserProtectionProxy(engine, this::handleNewScanResult);
        extensionBridge = new LocalApiBridgeServer(engine, this::handleNewScanResult);
        extensionBridge.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            clipboardWatcher.stopMonitoring();
            browserProxy.stopProxy();
            extensionBridge.stop();
        }));
    }

    /**
     * Attaches a native macOS / Windows JMenuBar with standard Edit menu actions (Cut, Copy, Paste, Select All).
     * This is required on macOS for Command+V keyboard shortcuts to route to Swing text fields.
     */
    private void setupNativeMenuBar() {
        JMenuBar menuBar = new JMenuBar();

        // File Menu
        JMenu fileMenu = new JMenu("File");
        JMenuItem exitItem = new JMenuItem("Exit PhishGuard");
        exitItem.addActionListener(e -> System.exit(0));
        fileMenu.add(exitItem);

        // Edit Menu (Enables native macOS Command+V / C / X)
        JMenu editMenu = new JMenu("Edit");

        JMenuItem pasteItem = new JMenuItem(new DefaultEditorKit.PasteAction());
        pasteItem.setText("Paste");
        pasteItem.setAccelerator(KeyStroke.getKeyStroke('V', Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()));

        JMenuItem copyItem = new JMenuItem(new DefaultEditorKit.CopyAction());
        copyItem.setText("Copy");
        copyItem.setAccelerator(KeyStroke.getKeyStroke('C', Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()));

        JMenuItem cutItem = new JMenuItem(new DefaultEditorKit.CutAction());
        cutItem.setText("Cut");
        cutItem.setAccelerator(KeyStroke.getKeyStroke('X', Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()));

        JMenuItem selectAllItem = new JMenuItem("Select All");
        selectAllItem.setAccelerator(KeyStroke.getKeyStroke('A', Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()));
        selectAllItem.addActionListener(e -> {
            Component focusOwner = KeyboardFocusManager.getCurrentKeyboardFocusManager().getFocusOwner();
            if (focusOwner instanceof javax.swing.text.JTextComponent tc) {
                tc.selectAll();
            }
        });

        editMenu.add(cutItem);
        editMenu.add(copyItem);
        editMenu.add(pasteItem);
        editMenu.addSeparator();
        editMenu.add(selectAllItem);

        // Actions Menu
        JMenu actionsMenu = new JMenu("Actions");
        JMenuItem quickCheckItem = new JMenuItem("1-Click Paste & Check");
        quickCheckItem.setAccelerator(KeyStroke.getKeyStroke("alt V"));
        quickCheckItem.addActionListener(e -> {
            if (scannerPanel != null) {
                scannerPanel.setInputText(getClipboardText());
                scannerPanel.executeAnalysis();
            }
        });
        actionsMenu.add(quickCheckItem);

        menuBar.add(fileMenu);
        menuBar.add(editMenu);
        menuBar.add(actionsMenu);

        setJMenuBar(menuBar);
    }

    private String getClipboardText() {
        try {
            java.awt.datatransfer.Clipboard cb = Toolkit.getDefaultToolkit().getSystemClipboard();
            if (cb.isDataFlavorAvailable(java.awt.datatransfer.DataFlavor.stringFlavor)) {
                return (String) cb.getData(java.awt.datatransfer.DataFlavor.stringFlavor);
            }
        } catch (Exception ignored) {}
        return "";
    }

    private void handleToggleMonitoring(boolean start) {
        if (start) {
            clipboardWatcher.startMonitoring();
        } else {
            clipboardWatcher.stopMonitoring();
        }
        statusBanner.setMonitoringState(start);
        floatingBadge.updateMonitoringState(start);
    }

    private void handleToggleBadgeVisibility(boolean visible) {
        floatingBadge.setVisible(visible);
    }

    private void handleToggleProxy(boolean start) {
        if (start) {
            boolean ok = browserProxy.startProxy();
            safeBrowserPanel.setProxyState(ok);
            if (ok) {
                JOptionPane.showMessageDialog(this,
                        "Local Java Proxy is now ACTIVE on 127.0.0.1:8888.\n\n" +
                                "Only confirmed PHISHING sites will trigger a warning prompt (at most 1 at a time).\n" +
                                "Remember to turn off macOS Wi-Fi Proxies when closing PhishGuard.",
                        "Browser Proxy Active (127.0.0.1:8888)",
                        JOptionPane.INFORMATION_MESSAGE);
            } else {
                JOptionPane.showMessageDialog(this,
                        "Could not bind port 8888 (already in use).",
                        "Proxy Notice",
                        JOptionPane.WARNING_MESSAGE);
            }
        } else {
            browserProxy.stopProxy();
            safeBrowserPanel.setProxyState(false);
        }
    }

    private void handleNewScanResult(ScanResult result) {
        if (result == null) return;
        SwingUtilities.invokeLater(() -> {
            statusBanner.updateStatus(result);
            floatingBadge.displayVerdict(result);
            auditPanel.refreshAuditTable();
            scannerPanel.updateAnalysisDisplay(result);
        });
    }

    private void handleRoleChange(User newUser) {
        this.currentUser = newUser;
        blacklistPanel.setCurrentUser(newUser);
    }

    public static void main(String[] args) {
        System.setProperty("apple.laf.useScreenMenuBar", "true");
        System.setProperty("com.apple.mrj.application.apple.menu.about.name", "PhishGuard");

        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {}

        SwingUtilities.invokeLater(() -> {
            MainFrame frame = new MainFrame();
            frame.setVisible(true);
        });
    }
}
