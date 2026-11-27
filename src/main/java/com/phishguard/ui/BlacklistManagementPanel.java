package com.phishguard.ui;

import com.phishguard.dao.BlacklistDAO;
import com.phishguard.exception.EmptyBatchFileException;
import com.phishguard.model.AdminUser;
import com.phishguard.model.ScanResult;
import com.phishguard.model.User;
import com.phishguard.service.BatchScanService;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.io.File;
import java.util.List;
import java.util.function.Consumer;

/**
 * Tab 3 — Domain Blacklist Management & Batch File Ingestion (Admin Controlled).
 */
public class BlacklistManagementPanel extends JPanel {

    private final BlacklistDAO blacklistDAO;
    private final BatchScanService batchScanService;
    private final Consumer<ScanResult> onScanResultProduced;
    private final Runnable onAuditUpdated;

    private User currentUser;
    private final DefaultListModel<String> blacklistModel;
    private final JList<String> blacklistUIList;
    private final JTextField newDomainField;
    private final JButton addDomainBtn;
    private final JButton removeDomainBtn;
    private final JButton importBatchBtn;
    private final JLabel accessWarningLabel;
    private final JProgressBar batchProgressBar;

    public BlacklistManagementPanel(BlacklistDAO blacklistDAO,
                                  BatchScanService batchScanService,
                                  User initialUser,
                                  Consumer<ScanResult> onScanResultProduced,
                                  Runnable onAuditUpdated) {
        this.blacklistDAO = blacklistDAO;
        this.batchScanService = batchScanService;
        this.currentUser = initialUser;
        this.onScanResultProduced = onScanResultProduced;
        this.onAuditUpdated = onAuditUpdated;

        setLayout(new BorderLayout(15, 15));
        setBorder(new EmptyBorder(15, 15, 15, 15));
        setBackground(new Color(0xF8, 0xF9, 0xFA));

        // Header Banner with Access Warning if non-admin
        JPanel topPanel = new JPanel(new BorderLayout());
        topPanel.setOpaque(false);

        accessWarningLabel = new JLabel("Security Administrator Workspace — Domain Blacklisting & Threat Ingestion");
        accessWarningLabel.setFont(new Font("Segoe UI", Font.BOLD, 14));
        accessWarningLabel.setForeground(new Color(0x37, 0x47, 0x4F));
        topPanel.add(accessWarningLabel, BorderLayout.WEST);

        add(topPanel, BorderLayout.NORTH);

        // Center split: Left = Blacklist Management, Right = Batch Ingestion
        JPanel centerGrid = new JPanel(new GridLayout(1, 2, 15, 0));
        centerGrid.setOpaque(false);

        // --- Left: Blacklist List & Controls ---
        JPanel leftBox = new JPanel(new BorderLayout(0, 10));
        leftBox.setBackground(Color.WHITE);
        leftBox.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder(BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC)), "Active Domain Blacklist (O(1) Memory Engine)", TitledBorder.LEFT, TitledBorder.TOP, new Font("Segoe UI", Font.BOLD, 12)),
                new EmptyBorder(10, 10, 10, 10)
        ));

        blacklistModel = new DefaultListModel<>();
        blacklistUIList = new JList<>(blacklistModel);
        blacklistUIList.setFont(new Font("Monospaced", Font.PLAIN, 12));
        blacklistUIList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        leftBox.add(new JScrollPane(blacklistUIList), BorderLayout.CENTER);

        JPanel domainInputPanel = new JPanel(new BorderLayout(8, 0));
        domainInputPanel.setOpaque(false);
        newDomainField = new JTextField();
        newDomainField.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        domainInputPanel.add(newDomainField, BorderLayout.CENTER);

        addDomainBtn = new JButton("Add Domain");
        addDomainBtn.setFont(new Font("Segoe UI", Font.BOLD, 11));
        addDomainBtn.addActionListener(e -> addDomain());
        domainInputPanel.add(addDomainBtn, BorderLayout.EAST);

        removeDomainBtn = new JButton("Remove Selected Domain");
        removeDomainBtn.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        removeDomainBtn.addActionListener(e -> removeSelectedDomain());

        JPanel domainActions = new JPanel(new GridLayout(2, 1, 0, 6));
        domainActions.setOpaque(false);
        domainActions.add(domainInputPanel);
        domainActions.add(removeDomainBtn);

        leftBox.add(domainActions, BorderLayout.SOUTH);
        centerGrid.add(leftBox);

        // --- Right: Batch URL File Ingestion ---
        JPanel rightBox = new JPanel(new BorderLayout(0, 12));
        rightBox.setBackground(Color.WHITE);
        rightBox.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder(BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC)), "Bulk URL Ingestion & Rapid Triage", TitledBorder.LEFT, TitledBorder.TOP, new Font("Segoe UI", Font.BOLD, 12)),
                new EmptyBorder(12, 12, 12, 12)
        ));

        JTextArea batchInfoArea = new JTextArea();
        batchInfoArea.setEditable(false);
        batchInfoArea.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        batchInfoArea.setLineWrap(true);
        batchInfoArea.setWrapStyleWord(true);
        batchInfoArea.setText("""
                Automated Batch Threat Analyzer:
                
                • Ingests plain text files (.txt) containing target URLs line by line.
                • Dispatches all URLs through the multi-tiered Hybrid Threat Engine (Blacklist -> Cloud Threat API -> Local Weka ML).
                • Auto-populates threat intelligence forensics into the audit log.
                • Updates active telemetry gauges with bulk metrics.
                • Prompts for optional immediate CSV audit export on completion.
                """);
        batchInfoArea.setBackground(new Color(0xFA, 0xFA, 0xFA));
        batchInfoArea.setBorder(new EmptyBorder(10, 10, 10, 10));

        rightBox.add(batchInfoArea, BorderLayout.CENTER);

        JPanel bottomBatchPanel = new JPanel(new GridLayout(2, 1, 0, 8));
        bottomBatchPanel.setOpaque(false);

        batchProgressBar = new JProgressBar();
        batchProgressBar.setStringPainted(true);
        batchProgressBar.setString("Ready for batch ingestion");
        batchProgressBar.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        bottomBatchPanel.add(batchProgressBar);

        importBatchBtn = new JButton("Import URL List (.txt)");
        importBatchBtn.setFont(new Font("Segoe UI", Font.BOLD, 13));
        importBatchBtn.setBackground(new Color(0x00, 0x89, 0x7B));
        importBatchBtn.setForeground(Color.BLACK);
        importBatchBtn.setPreferredSize(new Dimension(180, 36));
        importBatchBtn.addActionListener(e -> importBatchFile());

        JPanel importBtnPanel = new JPanel(new FlowLayout(FlowLayout.CENTER));
        importBtnPanel.setOpaque(false);
        importBtnPanel.add(importBatchBtn);
        bottomBatchPanel.add(importBtnPanel);

        rightBox.add(bottomBatchPanel, BorderLayout.SOUTH);

        centerGrid.add(rightBox);
        add(centerGrid, BorderLayout.CENTER);

        refreshBlacklistDisplay();
        enforcePermissions();
    }

    public void setCurrentUser(User user) {
        this.currentUser = user;
        enforcePermissions();
    }

    private void enforcePermissions() {
        boolean canManage = currentUser != null && currentUser.canManageBlacklist();
        addDomainBtn.setEnabled(canManage);
        removeDomainBtn.setEnabled(canManage);
        newDomainField.setEnabled(canManage);
        importBatchBtn.setEnabled(canManage);

        if (!canManage) {
            accessWarningLabel.setText("⚠ READ-ONLY: Switch Role selector to ADMIN in Threat Scanner to manage domain rules.");
            accessWarningLabel.setForeground(new Color(0xC6, 0x28, 0x28));
        } else {
            accessWarningLabel.setText("Security Administrator Workspace — Domain Blacklisting & Threat Ingestion");
            accessWarningLabel.setForeground(new Color(0x1B, 0x5E, 0x20));
        }
    }

    private void refreshBlacklistDisplay() {
        blacklistModel.clear();
        for (String domain : blacklistDAO.findAll()) {
            blacklistModel.addElement(domain);
        }
    }

    private void addDomain() {
        String domain = newDomainField.getText().trim();
        if (domain.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Please enter a valid domain to blacklist.", "Validation Error", JOptionPane.WARNING_MESSAGE);
            return;
        }
        domain = domain.replaceFirst("^https?://", "").replaceAll("/.*$", "");
        blacklistDAO.save(domain);
        newDomainField.setText("");
        refreshBlacklistDisplay();
        JOptionPane.showMessageDialog(this, "Domain [" + domain + "] registered to active blacklist.", "Success", JOptionPane.INFORMATION_MESSAGE);
    }

    private void removeSelectedDomain() {
        String selected = blacklistUIList.getSelectedValue();
        if (selected == null) {
            JOptionPane.showMessageDialog(this, "Select a domain to remove.", "Notice", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        blacklistDAO.deleteById(selected);
        refreshBlacklistDisplay();
        JOptionPane.showMessageDialog(this, "Domain [" + selected + "] removed from blacklist.", "Success", JOptionPane.INFORMATION_MESSAGE);
    }

    private void importBatchFile() {
        JFileChooser chooser = new JFileChooser();
        int res = chooser.showOpenDialog(this);
        if (res == JFileChooser.APPROVE_OPTION) {
            File selected = chooser.getSelectedFile();
            importBatchBtn.setEnabled(false);
            batchProgressBar.setIndeterminate(true);
            batchProgressBar.setString("Triaging batch payloads...");

            new Thread(() -> {
                try {
                    List<ScanResult> scanResults = batchScanService.processBatchFile(selected);
                    SwingUtilities.invokeLater(() -> {
                        batchProgressBar.setIndeterminate(false);
                        batchProgressBar.setValue(100);
                        batchProgressBar.setString("Completed (" + scanResults.size() + " items)");
                        importBatchBtn.setEnabled(true);

                        if (onAuditUpdated != null) onAuditUpdated.run();
                        if (!scanResults.isEmpty() && onScanResultProduced != null) {
                            onScanResultProduced.accept(scanResults.get(scanResults.size() - 1));
                        }

                        int choice = JOptionPane.showConfirmDialog(this,
                                "Batch Analysis Completed!\nTriaged " + scanResults.size() + " URLs successfully.\n\nWould you like to export an Audit CSV report now?",
                                "Batch Scan Complete",
                                JOptionPane.YES_NO_OPTION,
                                JOptionPane.INFORMATION_MESSAGE);

                        if (choice == JOptionPane.YES_OPTION) {
                            promptCsvExport(scanResults);
                        }
                    });
                } catch (EmptyBatchFileException ex) {
                    SwingUtilities.invokeLater(() -> {
                        batchProgressBar.setIndeterminate(false);
                        batchProgressBar.setString("Failed: Empty file");
                        importBatchBtn.setEnabled(true);
                        JOptionPane.showMessageDialog(this, ex.getMessage(), "File Ingestion Error", JOptionPane.WARNING_MESSAGE);
                    });
                } catch (Exception ex) {
                    SwingUtilities.invokeLater(() -> {
                        batchProgressBar.setIndeterminate(false);
                        batchProgressBar.setString("Error occurred");
                        importBatchBtn.setEnabled(true);
                        JOptionPane.showMessageDialog(this, "Error processing batch: " + ex.getMessage(), "Batch Error", JOptionPane.ERROR_MESSAGE);
                    });
                }
            }).start();
        }
    }

    private void promptCsvExport(List<ScanResult> results) {
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("batch_audit_report.csv"));
        int res = chooser.showSaveDialog(this);
        if (res == JFileChooser.APPROVE_OPTION) {
            File dest = chooser.getSelectedFile();
            try {
                batchScanService.exportAuditReportCsv(results, dest);
                JOptionPane.showMessageDialog(this, "Audit report exported successfully to:\n" + dest.getAbsolutePath(), "Export Complete", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Failed to export CSV: " + ex.getMessage(), "Export Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }
}
