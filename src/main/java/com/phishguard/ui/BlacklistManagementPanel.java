package com.phishguard.ui;

import com.phishguard.dao.BlacklistDAO;
import com.phishguard.exception.EmptyBatchFileException;
import com.phishguard.model.AdminUser;
import com.phishguard.model.ScanResult;
import com.phishguard.model.User;
import com.phishguard.service.BatchScanService;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.io.File;
import java.util.List;
import java.util.function.Consumer;

/**
 * Tab 3 — Domain Blacklist Management & Batch File Ingestion (Admin Controlled).
 * Upgraded with card-based layouts, styled inputs, and modern progress indicators.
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

        setLayout(new BorderLayout(16, 16));
        setBorder(new EmptyBorder(16, 20, 16, 20));
        setBackground(new Color(0xF4, 0xF6, 0xF9));

        // Header Banner with Access Warning if non-admin
        JPanel topPanel = new JPanel(new BorderLayout());
        topPanel.setOpaque(false);

        accessWarningLabel = new JLabel("Security Administrator Workspace — Domain Blacklisting & Threat Ingestion");
        accessWarningLabel.setFont(new Font("Segoe UI", Font.BOLD, 13));
        accessWarningLabel.setForeground(new Color(0x37, 0x47, 0x4F));
        topPanel.add(accessWarningLabel, BorderLayout.WEST);

        add(topPanel, BorderLayout.NORTH);

        // Center Split: Left = Blacklist Management, Right = Batch Ingestion
        JPanel centerGrid = new JPanel(new GridLayout(1, 2, 16, 0));
        centerGrid.setOpaque(false);

        // --- Left: Blacklist List & Controls ---
        JPanel leftBox = new JPanel(new BorderLayout(0, 12)) {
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
        leftBox.setOpaque(false);
        leftBox.setBorder(new EmptyBorder(14, 16, 14, 16));

        JLabel blHeader = new JLabel("ACTIVE DOMAIN BLACKLIST (O(1) MEMORY ENGINE)");
        blHeader.setFont(new Font("Segoe UI", Font.BOLD, 12));
        blHeader.setForeground(new Color(0x26, 0x32, 0x38));
        leftBox.add(blHeader, BorderLayout.NORTH);

        blacklistModel = new DefaultListModel<>();
        blacklistUIList = new JList<>(blacklistModel);
        blacklistUIList.setFont(new Font("Monospaced", Font.PLAIN, 12));
        blacklistUIList.setBackground(new Color(0xFA, 0xFB, 0xFD));
        blacklistUIList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        JScrollPane blScroll = new JScrollPane(blacklistUIList);
        blScroll.setBorder(BorderFactory.createLineBorder(new Color(0xDC, 0xE1, 0xE7)));
        leftBox.add(blScroll, BorderLayout.CENTER);

        JPanel domainInputPanel = new JPanel(new BorderLayout(8, 0));
        domainInputPanel.setOpaque(false);
        newDomainField = new JTextField();
        newDomainField.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        newDomainField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(0xCF, 0xD8, 0xDC), 1),
                new EmptyBorder(6, 8, 6, 8)
        ));
        domainInputPanel.add(newDomainField, BorderLayout.CENTER);

        addDomainBtn = createStyledButton("Add Domain", new Color(0x00, 0x89, 0x7B), Color.WHITE);
        addDomainBtn.addActionListener(e -> addDomain());
        domainInputPanel.add(addDomainBtn, BorderLayout.EAST);

        removeDomainBtn = createStyledButton("Remove Selected Domain", new Color(0xC6, 0x28, 0x28), Color.WHITE);
        removeDomainBtn.addActionListener(e -> removeSelectedDomain());

        JPanel domainActions = new JPanel(new GridLayout(2, 1, 0, 8));
        domainActions.setOpaque(false);
        domainActions.add(domainInputPanel);
        domainActions.add(removeDomainBtn);

        leftBox.add(domainActions, BorderLayout.SOUTH);
        centerGrid.add(leftBox);

        // --- Right: Batch URL File Ingestion ---
        JPanel rightBox = new JPanel(new BorderLayout(0, 12)) {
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
        rightBox.setOpaque(false);
        rightBox.setBorder(new EmptyBorder(14, 16, 14, 16));

        JLabel batchHeader = new JLabel("BULK URL INGESTION & RAPID TRIAGE");
        batchHeader.setFont(new Font("Segoe UI", Font.BOLD, 12));
        batchHeader.setForeground(new Color(0x26, 0x32, 0x38));
        rightBox.add(batchHeader, BorderLayout.NORTH);

        JTextArea batchInfoArea = new JTextArea();
        batchInfoArea.setEditable(false);
        batchInfoArea.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        batchInfoArea.setLineWrap(true);
        batchInfoArea.setWrapStyleWord(true);
        batchInfoArea.setText("""
                Automated Bulk Security Pipeline:
                
                • Ingests plain text files (.txt) containing URLs line-by-line.
                • Dispatches payloads through the Hybrid Threat Engine:
                   [1] Real-time Domain Blacklist
                   [2] Cloud Safe Browsing API
                   [3] Weka Random Forest ML Classifier
                • Auto-populates forensic audits in Tab 2.
                • One-click export of batch results to RFC 4180 CSV reports.
                
                Select a formatted text file to initiate high-speed batch processing.
                """);
        batchInfoArea.setBackground(new Color(0xFA, 0xFB, 0xFD));
        batchInfoArea.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(0xDC, 0xE1, 0xE7)),
                new EmptyBorder(12, 12, 12, 12)
        ));

        rightBox.add(batchInfoArea, BorderLayout.CENTER);

        JPanel bottomBatchPanel = new JPanel(new GridLayout(2, 1, 0, 8));
        bottomBatchPanel.setOpaque(false);

        batchProgressBar = new JProgressBar();
        batchProgressBar.setStringPainted(true);
        batchProgressBar.setString("Ready for batch ingestion");
        batchProgressBar.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        bottomBatchPanel.add(batchProgressBar);

        importBatchBtn = createStyledButton("Import URL List (.txt)", new Color(0x0D, 0x47, 0xA1), Color.WHITE);
        importBatchBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        importBatchBtn.setPreferredSize(new Dimension(200, 36));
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
            JOptionPane.showMessageDialog(this, "Select a domain to remove.", "Selection Required", JOptionPane.INFORMATION_MESSAGE);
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
