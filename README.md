# PhishGuard Desktop

<p align="center">
  <img src="https://img.shields.io/badge/Java-17%2B-blue?style=for-the-badge&logo=openjdk" alt="Java 17+">
  <img src="https://img.shields.io/badge/ML-Weka%203.8.7-orange?style=for-the-badge" alt="Weka 3.8.7">
  <img src="https://img.shields.io/badge/Database-MySQL%209.1-blue?style=for-the-badge&logo=mysql" alt="MySQL 9.1">
  <img src="https://img.shields.io/badge/Status-Commercial%20Ready-green?style=for-the-badge" alt="Production Ready">
</p>

**PhishGuard Desktop** is an enterprise-grade, offline-capable, Machine Learning-powered Phishing URL and Scam Message Triage System designed for cybersecurity analysts, incident response teams, and secure corporate endpoints.

Built completely in **Java 17** with zero runtime Python dependencies, PhishGuard provides sub-millisecond threat detection by combining an in-memory synchronized domain blacklist, real-time cloud threat intelligence feeds (Google Safe Browsing v4), and an on-device Weka Random Forest classifier evaluating 12 lexical URL features.

---

## Key Features

- **Multi-Tiered Hybrid Threat Engine:**
  - **Tier 1 (Enterprise Blacklist):** Instant $O(1)$ memory lookup against known malicious hostnames synchronized with MySQL.
  - **Tier 2 (Cloud Threat Telemetry):** Live integration with Google Safe Browsing v4 API using native Java `HttpClient`.
  - **Tier 3 (Local Machine Learning):** In-process Random Forest classifier analyzing 12 lexical telemetry dimensions with self-healing automatic model training on first launch.
- **1-Click Per-Link Triage & Native macOS Paste:**
  - **`⚡ 1-Click Paste & Check`:** Instantly pulls whatever link is currently in your system clipboard and analyzes it in one click.
  - **Native Clipboard Keystrokes:** Full native support for `⌘V` (macOS Command+V), `Ctrl+V`, and right-click context menus.
  - **Preset Threat Links:** Built-in dropdown of sample phishing vectors and benign corporate domains for immediate testing.
- **Continuous Live Clipboard Auto-Scanning:**
  - Background daemon thread (`ClipboardWatcherThread`) monitors clipboard copy events every 800ms.
  - Extracts target links (`https?://\S+`) from raw text, emails, or chat messages.
  - Prominent **Start / Stop** toggle controls on both the top status banner and the desktop floating pill widget.
  - Automatically deduplicates consecutive URL copies and silences non-URL clipboard text without intrusive alert dialogs.
- **High-Contrast Visual Status Marks:**
  - `✔ SAFE` (Deep Green `#1B5E20`)
  - `⚠ SUSPICIOUS` (Amber `#E65100`)
  - `✖ PHISHING` (Crimson Red `#B71C1C`)
  - `⏸ AUTO-SCAN PAUSED` (Slate Gray `#455A64`)
- **Explainable Threat Forensics & 12-Feature Telemetry:**
  - Identifies human-readable risk indicators:
    - `"High-risk / abused Top-Level Domain detected (.xyz, .top, .cc, etc.)"`
    - `"Raw IP address used instead of registered domain (credential harvesting vector)"`
    - `"Embedded @ credential delimiter detected in URL structure"`
    - `"Excessive subdomain depth (4 levels) simulating brand legitimacy"`
    - `"High hyphen count in hostname (3 hyphens) indicates domain spoofing"`
    - `"Verified standard HTTPS hierarchy and benign lexical parameters"`
  - Full technical telemetry breakdown: `NumDots`, `SubdomainLevel`, `PathLevel`, `UrlLength`, `NumDash`, `NumDashInHostname`, `AtSymbol`, `TildeSymbol`, `NumUnderscore`, `NumPercent`, `NumQueryParams`, and `Direct IpAddress`.
- **Always-on-Top Floating Status Badge:**
  - Translucent desktop widget anchored in the bottom-right corner displaying real-time verdicts without interrupting active workflows.
- **Dual Persistence Architecture:**
  - Full relational persistence via MySQL JDBC with normalized schemas (`users`, `blacklist`, `scan_history`).
  - Automatic concurrent in-memory session store fallback if MySQL is offline.
- **Batch Processing & Forensic Reporting:**
  - Ingests `.txt` URL lists for bulk triage with a progress bar and instant one-click CSV audit export.

---

## Architectural Layout

```
com.phishguard
├── dao
│   ├── DBConnection.java          # Thread-safe Singleton MySQL connection manager
│   ├── Repository.java            # Generic CRUD interface contract
│   ├── ScanHistoryDAO.java        # Audit persistence with in-memory fallback
│   └── BlacklistDAO.java          # Domain blacklist repository with O(1) cache
├── exception
│   ├── DatabaseOperationException.java
│   ├── EmptyBatchFileException.java
│   └── InvalidUrlException.java
├── model
│   ├── AdminUser.java             # Elevated administrator user entity
│   ├── MessageSubmission.java     # Regex URL extractor from email/SMS text
│   ├── ScannableItem.java         # Base payload class with overloaded constructors
│   ├── ScanResult.java            # Forensic record with explainable indicators & session tally
│   ├── ScanSource.java            # Enum (AUTO_CLIPBOARD, MANUAL, BATCH_FILE)
│   ├── StandardUser.java          # Standard operator user entity
│   ├── ThreatStatus.java          # Enum (SAFE, SUSPICIOUS, PHISHING)
│   ├── UrlSubmission.java         # Direct URL submission payload
│   ├── User.java                  # Abstract RBAC domain model
│   └── UserRole.java              # Enum (USER, ADMIN)
├── service
│   ├── BatchScanService.java      # Bulk file reader & RFC 4180 CSV report exporter
│   ├── ClipboardWatcherThread.java# Dedicated Start/Stop clipboard poller (800ms)
│   ├── HybridThreatEngine.java    # Tiered orchestration classifier
│   ├── SafeBrowsingApiClassifier.java # Google Safe Browsing client
│   ├── ThreatClassifier.java      # Polymorphic strategy interface
│   └── WekaLocalClassifier.java   # Offline RandomForest ML classifier
├── ui
│   ├── AuditLogPanel.java         # Tab 2: JTable audit log with filter & CSV export
│   ├── BlacklistManagementPanel.java # Tab 3: Admin domain management & batch import
│   ├── FloatingStatusBadge.java   # Always-on-top desktop pill widget with Pause/Resume
│   ├── MainFrame.java             # Primary desktop application container & macOS menu bar
│   ├── ThreatScannerPanel.java    # Tab 1: Manual analyzer, 1-click paste, indicators & telemetry
│   └── ThreatStatusBanner.java    # Top threat status bar with Start/Stop toggle
└── util
    ├── ModelTrainer.java          # Self-healing baseline dataset and ML model trainer
    └── UrlFeatureExtractor.java   # 12-dimensional lexical feature extractor & indicators
```

---

## Quick Start Guide

### Prerequisites
- **Java Development Kit (JDK):** Version 17 or higher.
- **MySQL Database (Optional):** Version 8.0 or 9.x. If MySQL is offline, the application automatically runs in standalone in-memory mode.

### 1. Clone the Repository
```bash
git clone https://github.com/arya-ayyappa-halambi/PhishGuard-Desktop.git
cd PhishGuard-Desktop
```

### 2. Launch the Application
Run the launcher script:
```bash
chmod +x run.sh
./run.sh
```

Or execute directly with Java:
```bash
java -cp "target/classes:lib/*" com.phishguard.ui.MainFrame
```

### 3. Run Headless Diagnostic Verification
Run the automated verification suite to test model self-healing, blacklist checks, link extraction, batch ingestion, and CSV export:
```bash
java -Djava.awt.headless=true -cp "target/classes:lib/*" com.phishguard.EngineVerificationRunner
```

---

## Database Configuration (Optional)

To enable persistent relational audits:
1. Initialize the schema:
   ```bash
   mysql -u root -p < sql/schema.sql
   ```
2. Verify credentials in `src/main/resources/db.properties`:
   ```properties
   db.url=jdbc:mysql://localhost:3306/phishguard_db?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&connectTimeout=2000
   db.user=root
   db.password=password
   ```

---

## Commercial Security Standards
Designed for endpoint protection and security operations center (SOC) triage.
