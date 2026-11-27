package com.phishguard.dao;

import com.phishguard.exception.DatabaseOperationException;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ScanSource;
import com.phishguard.model.ThreatStatus;

import java.sql.*;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * DAO implementation for persisting threat scan audits.
 * Features an automatic in-memory cache and session fallback if MySQL is offline.
 */
public class ScanHistoryDAO implements Repository<ScanResult> {
    private static final Logger LOGGER = Logger.getLogger(ScanHistoryDAO.class.getName());
    
    // In-memory fallback / caching layer for resilience
    private final Map<String, ScanResult> inMemoryStore = new ConcurrentHashMap<>();

    @Override
    public void save(ScanResult result) throws DatabaseOperationException {
        if (result == null || result.getScanId() == null) {
            return;
        }
        // Always mirror to in-memory store
        inMemoryStore.put(result.getScanId(), result);

        String sql = "INSERT INTO scan_history (scan_id, url, source_type, detection_engine, risk_score, status_mark, lexical_telemetry, scanned_at) " +
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conn = DBConnection.getInstance().getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, result.getScanId());
            stmt.setString(2, result.getUrl());
            stmt.setString(3, result.getSourceType().name());
            stmt.setString(4, result.getDetectionEngine());
            stmt.setDouble(5, result.getRiskScore());
            stmt.setString(6, result.getStatusMark().name());
            stmt.setString(7, result.getLexicalTelemetry());
            stmt.setTimestamp(8, Timestamp.valueOf(result.getScannedAt() != null ? result.getScannedAt() : LocalDateTime.now()));
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.log(Level.FINE, "MySQL persistence bypassed (operating in standalone in-memory mode): {0}", e.getMessage());
        }
    }

    @Override
    public Optional<ScanResult> findById(String id) throws DatabaseOperationException {
        String sql = "SELECT * FROM scan_history WHERE scan_id = ?";
        try (Connection conn = DBConnection.getInstance().getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, id);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        } catch (SQLException e) {
            LOGGER.log(Level.FINE, "Reading from memory cache for id: {0}", id);
        }
        return Optional.ofNullable(inMemoryStore.get(id));
    }

    @Override
    public List<ScanResult> findAll() throws DatabaseOperationException {
        List<ScanResult> list = new ArrayList<>();
        String sql = "SELECT * FROM scan_history ORDER BY scanned_at DESC";
        try (Connection conn = DBConnection.getInstance().getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                ScanResult res = mapRow(rs);
                list.add(res);
                inMemoryStore.put(res.getScanId(), res);
            }
            return list;
        } catch (SQLException e) {
            LOGGER.log(Level.FINE, "Falling back to in-memory audit store ({0} records)", inMemoryStore.size());
            List<ScanResult> fallbackList = new ArrayList<>(inMemoryStore.values());
            fallbackList.sort((a, b) -> b.getScannedAt().compareTo(a.getScannedAt()));
            return fallbackList;
        }
    }

    @Override
    public void update(ScanResult result) throws DatabaseOperationException {
        if (result == null) return;
        inMemoryStore.put(result.getScanId(), result);

        String sql = "UPDATE scan_history SET url = ?, source_type = ?, detection_engine = ?, risk_score = ?, status_mark = ?, lexical_telemetry = ? WHERE scan_id = ?";
        try (Connection conn = DBConnection.getInstance().getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, result.getUrl());
            stmt.setString(2, result.getSourceType().name());
            stmt.setString(3, result.getDetectionEngine());
            stmt.setDouble(4, result.getRiskScore());
            stmt.setString(5, result.getStatusMark().name());
            stmt.setString(6, result.getLexicalTelemetry());
            stmt.setString(7, result.getScanId());
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.log(Level.FINE, "Update completed in-memory: {0}", e.getMessage());
        }
    }

    @Override
    public void deleteById(String id) throws DatabaseOperationException {
        inMemoryStore.remove(id);
        String sql = "DELETE FROM scan_history WHERE scan_id = ?";
        try (Connection conn = DBConnection.getInstance().getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, id);
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.log(Level.FINE, "Deleted from in-memory cache: {0}", id);
        }
    }

    private ScanResult mapRow(ResultSet rs) throws SQLException {
        String id = rs.getString("scan_id");
        String url = rs.getString("url");
        ScanSource src = ScanSource.valueOf(rs.getString("source_type"));
        String engine = rs.getString("detection_engine");
        double score = rs.getDouble("risk_score");
        ThreatStatus status = ThreatStatus.valueOf(rs.getString("status_mark"));
        String telemetry = rs.getString("lexical_telemetry");
        Timestamp ts = rs.getTimestamp("scanned_at");
        LocalDateTime dt = ts != null ? ts.toLocalDateTime() : LocalDateTime.now();

        return new ScanResult(id, url, src, engine, score, status, telemetry, dt);
    }
}
