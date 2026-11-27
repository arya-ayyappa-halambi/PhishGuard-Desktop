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
import java.io.File;
import java.util.List;
import java.util.logging.Logger;

/**
 * Tab 2 — Forensic Audit Log table with ThreatStatus filtering, entry deletion, and CSV export.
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
        setLayout(new BorderLayout(0, 10));
        setBorder(new EmptyBorder(12, 12, 12, 12));
        setBackground(new Color(0xF8, 0xF9, 0xFA));

        // Filter & Action Toolbar
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 5));
        toolbar.setOpaque(false);

        toolbar.add(new JLabel("Filter Verdict:"));
        filterDropdown = new JComboBox<>(new String[]{"ALL THREAT LEVELS", "SAFE", "SUSPICIOUS", "PHISHING"});
        filterDropdown.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        filterDropdown.addActionListener(e -> refreshAuditTable());
        toolbar.add(filterDropdown);

        JButton refreshBtn = new JButton("Refresh Audit Log");
        refreshBtn.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        refreshBtn.addActionListener(e -> refreshAuditTable());
        toolbar.add(refreshBtn);

        JButton deleteBtn = new JButton("Delete Entry");
        deleteBtn.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        deleteBtn.addActionListener(e -> deleteSelectedRecord());
        toolbar.add(deleteBtn);

        JButton exportCsvBtn = new JButton("Export Audit CSV");
        exportCsvBtn.setFont(new Font("Segoe UI", Font.BOLD, 12));
        exportCsvBtn.setBackground(new Color(0x19, 0x76, 0xD2));
        exportCsvBtn.setForeground(Color.BLACK);
        exportCsvBtn.addActionListener(e -> exportToCsv());
        toolbar.add(exportCsvBtn);

        add(toolbar, BorderLayout.NORTH);

        // Data Table Configuration
        String[] columns = {"Scan ID", "Target URL", "Source", "Engine", "Risk Confidence", "Status Mark", "Inspected At"};
        tableModel = new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        auditTable = new JTable(tableModel);
        auditTable.setRowHeight(26);
        auditTable.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        auditTable.getTableHeader().setFont(new Font("Segoe UI", Font.BOLD, 12));
        auditTable.getTableHeader().setBackground(new Color(0xEC, 0xEE, 0xF1));
        auditTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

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

        // Set column widths
        auditTable.getColumnModel().getColumn(0).setPreferredWidth(75);
        auditTable.getColumnModel().getColumn(1).setPreferredWidth(280);
        auditTable.getColumnModel().getColumn(2).setPreferredWidth(100);
        auditTable.getColumnModel().getColumn(3).setPreferredWidth(90);
        auditTable.getColumnModel().getColumn(4).setPreferredWidth(95);
        auditTable.getColumnModel().getColumn(5).setPreferredWidth(120);
        auditTable.getColumnModel().getColumn(6).setPreferredWidth(140);

        JScrollPane scrollPane = new JScrollPane(auditTable);
        add(scrollPane, BorderLayout.CENTER);

        refreshAuditTable();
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
                tableModel.addRow(new Object[]{
                        r.getScanId(),
                        r.getUrl(),
                        r.getSourceType().getDisplayName(),
                        r.getDetectionEngine(),
                        String.format("%.1f%%", r.getRiskScore() * 100.0),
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
            JOptionPane.showMessageDialog(this, "Please select an audit record to delete.", "Notice", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        String scanId = (String) tableModel.getValueAt(selectedRow, 0);
        int confirm = JOptionPane.showConfirmDialog(this,
                "Delete audit record [" + scanId + "] from persistence?",
                "Confirm Deletion",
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
                        "Successfully exported " + list.size() + " records to:\n" + dest.getAbsolutePath(),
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
