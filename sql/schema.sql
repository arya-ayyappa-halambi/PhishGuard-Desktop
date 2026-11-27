-- ============================================================================
-- PhishGuard Desktop - Enterprise Relational Persistence Schema
-- Database: phishguard_db
-- ============================================================================

CREATE DATABASE IF NOT EXISTS phishguard_db;
USE phishguard_db;

-- 1. Users table with RBAC roles
CREATE TABLE IF NOT EXISTS users (
    user_id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(128) NOT NULL UNIQUE,
    role VARCHAR(20) NOT NULL DEFAULT 'USER',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 2. Domain Blacklist table for real-time edge blocking
CREATE TABLE IF NOT EXISTS blacklist (
    blacklist_id INT AUTO_INCREMENT PRIMARY KEY,
    domain VARCHAR(255) NOT NULL UNIQUE,
    reason VARCHAR(255) DEFAULT 'Known phishing domain or malicious host',
    added_by INT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_blacklist_user FOREIGN KEY (added_by) REFERENCES users(user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 3. Scan History audit log table
CREATE TABLE IF NOT EXISTS scan_history (
    scan_id VARCHAR(64) PRIMARY KEY,
    url TEXT NOT NULL,
    source_type VARCHAR(30) NOT NULL,
    detection_engine VARCHAR(30) NOT NULL,
    risk_score DOUBLE NOT NULL,
    status_mark VARCHAR(30) NOT NULL,
    lexical_telemetry TEXT NULL,
    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Seed default operator accounts
INSERT IGNORE INTO users (user_id, username, email, role) VALUES 
(1, 'sec_analyst', 'analyst@phishguard.internal', 'USER'),
(2, 'admin_operator', 'admin@phishguard.internal', 'ADMIN');

-- Seed high-risk domain threats
INSERT IGNORE INTO blacklist (domain, reason, added_by) VALUES 
('paypal-login-security.account-update.xyz', 'Credential phishing clone', 2),
('bankofamerica-verify-session.net', 'Financial spoofing site', 2),
('secure-wellsfargo-login.top', 'Credential theft phishing portal', 2),
('appleid-device-verify.com', 'Apple ID credential harvesting', 2),
('metamask-wallet-recover.cc', 'Cryptocurrency wallet seed phrase phish', 2);
