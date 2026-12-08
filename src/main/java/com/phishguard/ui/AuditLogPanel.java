package com.phishguard.ui;

import com.phishguard.dao.ScanHistoryDAO;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ThreatStatus;
import com.phishguard.service.BatchScanService;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.io.File;
import java.util.List;
import java.util.logging.Logger;

/**
 * Tab 2 — Forensic Audit Log table with ThreatStatus filtering, entry deletion, and CSV export.
 * Upgraded with modern elevated table styling, hover indicators, and rounded action buttons.
 */
public class AuditLogPanel extends JPanel {
    private static final Logger LOGGER = Logger.getLogger(AuditLogPanel.class.getName());

    private final ScanHistoryDAO scanHistoryDAO;
    private final BatchScanService batchScanService;
    private final DefaultTableModel tableModel;
    private final JTable auditTable;
    private final JComboBox<String> filterDropdown;

    public AuditLogPanel(ScanHistoryDAO scanHistoryDAO, BatchScanService batchScanService) {
        this.scanHistoryDAO = scanHistoryDAO;
        this.batchScanService = batchScanService;
        setLayout(new BorderLayout(0, 12));
        setBorder(new EmptyBorder(16, 20, 16, 20));
        setBackground(new Color(0xF4, 0xF6, 0xF9));

        // Filter & Action Toolbar
        JPanel toolbar = new JPanel(new BorderLayout());
        toolbar.setOpaque(false);

        JPanel leftActions = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        leftActions.setOpaque(false);

        JLabel filterLbl = new JLabel("FILTER BY VERDICT:");
        filterLbl.setFont(new Font("Segoe UI", Font.BOLD, 11));
        filterLbl.setForeground(new Color(0x37, 0x47, 0x4F));
        leftActions.add(filterLbl);

        filterDropdown = new JComboBox<>(new String[]{"ALL THREAT LEVELS", "SAFE", "SUSPICIOUS", "PHISHING"});
        filterDropdown.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        filterDropdown.setBackground(Color.WHITE);
        filterDropdown.addActionListener(e -> refreshAuditTable());
        leftActions.add(filterDropdown);

        JButton refreshBtn = createStyledButton("↻ Refresh Audit", new Color(0x45, 0x5A, 0x64), Color.WHITE);
        refreshBtn.addActionListener(e -> refreshAuditTable());
        leftActions.add(refreshBtn);

        toolbar.add(leftActions, BorderLayout.WEST);

        JPanel rightActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        rightActions.setOpaque(false);

        JButton deleteBtn = createStyledButton("Delete Record", new Color(0xC6, 0x28, 0x28), Color.WHITE);
        deleteBtn.addActionListener(e -> deleteSelectedRecord());
        rightActions.add(deleteBtn);

        JButton exportCsvBtn = createStyledButton("Export Audit CSV", new Color(0x02, 0x77, 0xBD), Color.WHITE);
        exportCsvBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        exportCsvBtn.addActionListener(e -> exportToCsv());
        rightActions.add(exportCsvBtn);

        toolbar.add(rightActions, BorderLayout.EAST);
        add(toolbar, BorderLayout.NORTH);

        // Data Table Configuration
        String[] columns = {"Scan ID", "Target URL", "Source", "Engine", "Verdict Confidence", "Status Mark", "Inspected At"};
        tableModel = new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        auditTable = new JTable(tableModel);
        auditTable.setRowHeight(30);
        auditTable.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        auditTable.setShowVerticalLines(false);
        auditTable.setGridColor(new Color(0xEE, 0xF0, 0xF2));
        auditTable.getTableHeader().setFont(new Font("Segoe UI", Font.BOLD, 12));
        auditTable.getTableHeader().setBackground(new Color(0xE3, 0xE8, 0xEE));
        auditTable.getTableHeader().setForeground(new Color(0x26, 0x32, 0x38));
        auditTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        auditTable.setSelectionBackground(new Color(0xE3, 0xF2, 0xFD));
        auditTable.setSelectionForeground(Color.BLACK);

        // Custom Cell Renderer for colorful status marks
        auditTable.getColumnModel().getColumn(5).setCellRenderer(new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
                JLabel lbl = (JLabel) super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
                lbl.setFont(new Font("Segoe UI", Font.BOLD, 12));
                lbl.setHorizontalAlignment(SwingConstants.CENTER);
                if (value != null) {
                    String v = value.toString();
                    if (v.contains("SAFE")) {
                        lbl.setForeground(new Color(0x1B, 0x5E, 0x20));
                    } else if (v.contains("SUSPICIOUS")) {
                        lbl.setForeground(new Color(0xE6, 0x51, 0x00));
                    } else if (v.contains("PHISHING")) {
                        lbl.setForeground(new Color(0xB7, 0x1C, 0x1C));
                    }
                }
                return lbl;
            }
        });

        auditTable.getColumnModel().getColumn(0).setPreferredWidth(80);
        auditTable.getColumnModel().getColumn(1).setPreferredWidth(320);
        auditTable.getColumnModel().getColumn(2).setPreferredWidth(110);
        auditTable.getColumnModel().getColumn(3).setPreferredWidth(95);
        auditTable.getColumnModel().getColumn(4).setPreferredWidth(90);
        auditTable.getColumnModel().getColumn(5).setPreferredWidth(130);
        auditTable.getColumnModel().getColumn(6).setPreferredWidth(140);

        JScrollPane scrollPane = new JScrollPane(auditTable);
        scrollPane.setBorder(BorderFactory.createLineBorder(new Color(0xDC, 0xE1, 0xE7)));
        scrollPane.getViewport().setBackground(Color.WHITE);
        add(scrollPane, BorderLayout.CENTER);

        refreshAuditTable();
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

    public synchronized void refreshAuditTable() {
        tableModel.setRowCount(0);
        String selectedFilter = (String) filterDropdown.getSelectedItem();

        try {
            List<ScanResult> list = scanHistoryDAO.findAll();
            for (ScanResult r : list) {
                if (selectedFilter != null && !selectedFilter.equals("ALL THREAT LEVELS")) {
                    if (!r.getStatusMark().name().equalsIgnoreCase(selectedFilter)) {
                        continue;
                    }
                }
                String confText = r.getStatusMark() == ThreatStatus.SAFE
                        ? String.format("%.1f%% Safe", r.getVerdictConfidencePercent())
                        : String.format("%.1f%% Threat", r.getRiskScore() * 100.0);
                tableModel.addRow(new Object[]{
                        r.getScanId(),
                        r.getUrl(),
                        r.getSourceType().getDisplayName(),
                        r.getDetectionEngine(),
                        confText,
                        r.getStatusMark().getLabel(),
                        r.getScannedAt() != null ? r.getScannedAt().toString().replace('T', ' ') : ""
                });
            }
        } catch (Exception e) {
            LOGGER.warning("Could not fetch audits: " + e.getMessage());
        }
    }

    private void deleteSelectedRecord() {
        int selectedRow = auditTable.getSelectedRow();
        if (selectedRow < 0) {
            JOptionPane.showMessageDialog(this, "Please select an audit record to delete.", "Selection Required", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        String scanId = (String) tableModel.getValueAt(selectedRow, 0);
        int confirm = JOptionPane.showConfirmDialog(this,
                "Delete forensic audit record [" + scanId + "] from local persistence?",
                "Confirm Record Deletion",
                JOptionPane.YES_NO_OPTION);

        if (confirm == JOptionPane.YES_OPTION) {
            scanHistoryDAO.deleteById(scanId);
            refreshAuditTable();
            JOptionPane.showMessageDialog(this, "Audit record deleted successfully.", "Success", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void exportToCsv() {
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("phishguard_audit_report.csv"));
        int choice = chooser.showSaveDialog(this);
        if (choice == JFileChooser.APPROVE_OPTION) {
            File dest = chooser.getSelectedFile();
            try {
                List<ScanResult> list = scanHistoryDAO.findAll();
                batchScanService.exportAuditReportCsv(list, dest);
                JOptionPane.showMessageDialog(this,
                        "Successfully exported " + list.size() + " forensic records to:\n" + dest.getAbsolutePath(),
                        "Audit Export Complete",
                        JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception e) {
                JOptionPane.showMessageDialog(this,
                        "Failed to export CSV: " + e.getMessage(),
                        "Export Error",
                        JOptionPane.ERROR_MESSAGE);
            }
        }
    }
}
