package com.phishguard.dao;

import com.phishguard.exception.DatabaseOperationException;

import java.sql.*;
import java.util.*;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * DAO managing malicious domain blacklist records in MySQL with fast memory set syncing.
 */
public class BlacklistDAO implements Repository<String> {
    private static final Logger LOGGER = Logger.getLogger(BlacklistDAO.class.getName());
    
    // In-memory set for rapid O(1) containment checks
    private final Set<String> cachedDomains = new ConcurrentSkipListSet<>(String.CASE_INSENSITIVE_ORDER);

    public BlacklistDAO() {
        seedDefaults();
        syncFromDatabase();
    }

    private void seedDefaults() {
        cachedDomains.add("paypal-login-security.account-update.xyz");
        cachedDomains.add("bankofamerica-verify-session.net");
        cachedDomains.add("secure-wellsfargo-login.top");
        cachedDomains.add("appleid-device-verify.com");
        cachedDomains.add("metamask-wallet-recover.cc");
        cachedDomains.add("netflix-payment-suspended.info");
        cachedDomains.add("chase-online-reactivation.biz");
    }

    public synchronized void syncFromDatabase() {
        String sql = "SELECT domain FROM blacklist";
        try (Connection conn = DBConnection.getInstance().getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                cachedDomains.add(rs.getString("domain").trim().toLowerCase());
            }
        } catch (SQLException e) {
            LOGGER.log(Level.FINE, "Database blacklist sync offline. Using local seed set ({0} entries).", cachedDomains.size());
        }
    }

    public Set<String> getCachedDomains() {
        return Collections.unmodifiableSet(cachedDomains);
    }

    public boolean isBlacklisted(String domain) {
        if (domain == null) return false;
        String clean = domain.trim().toLowerCase();
        if (cachedDomains.contains(clean)) {
            return true;
        }
        // Subdomain checking (e.g. sub.badsite.com -> badsite.com)
        for (String blocked : cachedDomains) {
            if (clean.endsWith("." + blocked)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public void save(String domain) throws DatabaseOperationException {
        if (domain == null || domain.trim().isEmpty()) return;
        String clean = domain.trim().toLowerCase();
        cachedDomains.add(clean);

        String sql = "INSERT IGNORE INTO blacklist (domain, reason, added_by) VALUES (?, ?, 2)";
        try (Connection conn = DBConnection.getInstance().getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, clean);
            stmt.setString(2, "Manually added by Security Administrator");
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.log(Level.FINE, "Blacklist entry saved to local memory: {0}", clean);
        }
    }

    @Override
    public Optional<String> findById(String domain) throws DatabaseOperationException {
        if (domain != null && cachedDomains.contains(domain.trim().toLowerCase())) {
            return Optional.of(domain.trim().toLowerCase());
        }
        return Optional.empty();
    }

    @Override
    public List<String> findAll() throws DatabaseOperationException {
        syncFromDatabase();
        return new ArrayList<>(cachedDomains);
    }

    @Override
    public void update(String domain) throws DatabaseOperationException {
        save(domain);
    }

    @Override
    public void deleteById(String domain) throws DatabaseOperationException {
        if (domain == null) return;
        String clean = domain.trim().toLowerCase();
        cachedDomains.remove(clean);

        String sql = "DELETE FROM blacklist WHERE domain = ?";
        try (Connection conn = DBConnection.getInstance().getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, clean);
            stmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.log(Level.FINE, "Removed domain from local cache: {0}", clean);
        }
    }
}
