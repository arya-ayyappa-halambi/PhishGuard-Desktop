# PhishGuard Desktop

<p align="center">
  <img src="https://img.shields.io/badge/Language-100%25%20Pure%20Java%2017-blue?style=for-the-badge&logo=openjdk" alt="Java 17">
  <img src="https://img.shields.io/badge/ML%20Engine-Weka%203.8.7%20RandomForest-orange?style=for-the-badge" alt="Weka 3.8.7">
  <img src="https://img.shields.io/badge/Dataset-500%2C000%2B%20URLs-teal?style=for-the-badge" alt="500k URLs">
  <img src="https://img.shields.io/badge/Database-MySQL%209.1%20%2B%20In--Memory-blue?style=for-the-badge&logo=mysql" alt="MySQL 9.1">
</p>

**PhishGuard Desktop** is a **100% Pure Java 17** enterprise-grade, offline-capable, Machine Learning-powered **Phishing URL & Scam Message Triage System**. Built with zero runtime Python or JavaScript dependencies, it combines a 3-tier hybrid detection engine, a 500,000-URL trained Weka Random Forest model, live background clipboard monitoring, a built-in Safe Search & Link Guard browser, and MySQL persistence with automatic in-memory fallback.

---

## 1. Executive Summary & Core Capabilities

| Capability | Implementation | Purpose |
| :--- | :--- | :--- |
| **3-Tier Hybrid Detection** | `HybridThreatEngine` | Evaluates URLs through: (1) $O(1)$ Domain Blacklist, (2) Google Safe Browsing v4 API, and (3) On-device 22-Feature Weka Random Forest ML. |
| **Clear Verdict Confidence** | `ScanResult` | Reports unambiguous confidence meaning: e.g. **`97.4% Safe Confidence (2.6% Threat Risk)`** vs **`91.6% Phishing Confidence (High Threat)`**. |
| **McAfee-Style Desktop UI** | `ThreatScannerPanel`, `ThreatStatusBanner` | Custom Java 2D Site Safety Card, live `ThreatGaugeBar` meter (`0–40%` Safe, `40–75%` Caution, `75–100%` Phishing), and 3-layer protection status pills. |
| **Safe Search & Link Guard (Tab 4)** | `SafeBrowserPanel` | Search the web or load any URL inside Java; displays **`✔ SAFE`**, **`⚠ CAUTION`**, or **`✘ PHISHING`** tick marks next to every link and prompts before opening in your browser. |
| **Pure-Java Browser Proxy** | `BrowserProtectionProxy` | Optional local HTTP/HTTPS proxy (`127.0.0.1:8888`) with single-prompt lock and trusted-domain filtering to protect Safari, Chrome, Edge, or Firefox. |
| **Background Clipboard Monitor** | `ClipboardWatcherThread` | Daemon thread polling the system clipboard every `800ms` with `Start`/`Stop` controls, URL deduplication, and an always-on-top `FloatingStatusBadge`. |
| **Audit Persistence & Batch Triage** | `ScanHistoryDAO`, `BlacklistDAO`, `BatchScanService` | Normalized MySQL JDBC schema (`users`, `blacklist`, `scan_history`) with automatic in-memory fallback, `.txt` bulk scanning, and RFC 4180 CSV export. |

---

## 2. Technology Stack & Libraries Used

- **Core Runtime:** Java 17 (`javac`, Swing, Java 2D, `java.net.http.HttpClient`, `java.net.ServerSocket`, `ForkJoinPool`)
- **Build & Packaging:** Apache Maven (`pom.xml`)
- **Machine Learning:** `nz.ac.waikato.cms.weka:weka-stable:3.8.7` (in-process `RandomForest` classifier, `DenseInstance`, `Evaluation`, `SerializationHelper`)
- **Database Persistence:** `com.mysql:mysql-connector-j:9.1.0` (JDBC `PreparedStatement` CRUD + Singleton `DBConnection`)
- **External Threat Intelligence (Optional):** Google Safe Browsing v4 REST API (`safebrowsing.api.key` in `config.properties`, gracefully delegates to `LOCAL_ML` in `DEMO` or offline mode)

---

## 3. System Architecture & Object-Oriented Design

### Multi-Tiered Detection Pipeline

```
                         ┌─────────────────────────────────────┐
                         │  Manual Input / Clipboard / Batch / │
                         │  Tab 4 Safe Search / Proxy (8888)   │
                         └──────────────────┬──────────────────┘
                                            │
                                            ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│                              HybridThreatEngine                                   │
│                                                                                   │
│  [Tier 1] BlacklistDAO (O(1) HashSet + MySQL) ──(Match)──▶ 100.0% PHISHING        │
│       │ (Miss)                                                                    │
│       ▼                                                                           │
│  [Tier 2] SafeBrowsingApiClassifier (HttpClient) ─(Match)─▶ 98.0% PHISHING        │
│       │ (Offline / Clean / DEMO)                                                  │
│       ▼                                                                           │
│  [Tier 3] WekaLocalClassifier (22-Feature RandomForest + Calibrated Lexical Blend)│
└───────────────────────────────────────────┬───────────────────────────────────────┘
                                            │
             ┌──────────────────────────────┼──────────────────────────────┐
             ▼                              ▼                              ▼
  ┌─────────────────────┐      ┌────────────────────────┐      ┌──────────────────────┐
  │ ThreatStatusBanner  │      │  FloatingStatusBadge   │      │   ScanHistoryDAO     │
  │ & Site Safety Card  │      │  (Corner Protection)   │      │  (MySQL + Memory)    │
  └─────────────────────┘      └────────────────────────┘      └──────────────────────┘
```

### Package Structure (`com.phishguard`)

- **`model`**
  - `ScannableItem` (abstract base class with `abstract String extractTargetUrl()` and `getMetadataSummary()`), extended by `UrlSubmission` and `MessageSubmission` (extracts links from SMS/email text using `https?://\S+`).
  - `User` (abstract RBAC entity with `abstract boolean canManageBlacklist()`), extended by `StandardUser` and `AdminUser`.
  - `ScanResult` (encapsulates verdict, `PHISHING_THRESHOLD = 0.75`, session counter, `getVerdictConfidencePercent()`, `getConfidenceMeaningLabel()`, and `topRiskIndicators`).
  - Enums: `ThreatStatus { SAFE, SUSPICIOUS, PHISHING }`, `ScanSource { AUTO_CLIPBOARD, MANUAL, BATCH_FILE }`, `UserRole { USER, ADMIN }`.
- **`service`**
  - `ThreatClassifier` interface implemented polymorphically by `WekaLocalClassifier`, `SafeBrowsingApiClassifier`, and `HybridThreatEngine`.
  - `ClipboardWatcherThread`: clean `startMonitoring()` / `stopMonitoring()` / `isMonitoring()` lifecycle.
  - `BrowserProtectionProxy`: pure-Java `ServerSocket` HTTP/HTTPS proxy on `127.0.0.1:8888` with `AtomicBoolean` single-prompt lock.
  - `BatchScanService`: `BufferedReader` bulk `.txt` scanner and `BufferedWriter` CSV exporter.
- **`dao` & `exception`**
  - Generic `Repository<T>` implemented by `ScanHistoryDAO` and `BlacklistDAO`, backed by `DBConnection` singleton and automatic concurrent in-memory fallback.
  - Custom exceptions: `InvalidUrlException`, `EmptyBatchFileException`, `DatabaseOperationException`.
- **`util`**
  - `UrlFeatureExtractor`: computes 22 lexical & structural features and generates human-readable security findings.
  - `ModelTrainer`: self-healing baseline trainer on first launch.
  - `DatasetFetcher` & `OvernightModelTrainer`: large-scale open-source training & evaluation pipeline.
- **`ui`**
  - `MainFrame`, `ThreatStatusBanner`, `FloatingStatusBadge`, `ThreatScannerPanel`, `AuditLogPanel`, `BlacklistManagementPanel`, `SafeBrowserPanel`, and `VectorIcon` (anti-aliased Java 2D vector graphics).

---

## 4. Machine Learning Training & Feature Engineering

### 22-Feature Vector (`UrlFeatureExtractor`)

1. **Core 12 Lexical Signals (displayed in UI Telemetry Tiles):**
   - `NumDots`, `SubdomainLevel` (adjusted for `.ac.in` / `.co.uk`), `PathLevel`, `UrlLength`, `NumDash`, `NumDashInHostname`, `AtSymbol` (**authority-only** `user@host`, so `medium.com/@author` is never falsely flagged), `TildeSymbol`, `NumUnderscore`, `NumPercent`, `NumQueryComponents`, `IpAddress` (IPv4).
2. **Extended 10 Structural & Entropy Signals (used by the 22-Feature Model):**
   - `HostnameLength`, `HostnameEntropy` (Shannon entropy), `DigitRatioInHost`, `IsHttps`, `SuspiciousTld` (`.xyz`, `.top`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.icu`, `.cc`, `.work`), `IsPunycode` (`xn--`), `BrandSpoofInHost`, `SensitivePathTokens`, `DoubleSlashInPath`, `PathToUrlRatio`.

### How the 500,000-URL Model Was Trained (`DatasetFetcher` + `OvernightModelTrainer`)

1. **Open-Source Data Collection (500,000 Balanced URLs):**
   - **250,000 Benign URLs:** Fetched from the **Tranco Top 1M** domain ranking (`tranco-list.eu`) and procedurally augmented with realistic subdomains, multi-segment paths, underscores, hyphens, `@username` profiles, file extensions, and query parameters so the model generalizes to deep legitimate URLs.
   - **250,000 Phishing & Malicious URLs:** Fetched and deduplicated from **OpenPhish**, **URLhaus (abuse.ch)**, and **Phishing.Database**.
2. **Parallel Feature Extraction & 80/20 Split:**
   - Java `ForkJoinPool` extracted all 500,000 feature vectors in `0.56` seconds.
   - Split into **400,000 Training** and **100,000 Unseen Holdout Test** instances.
3. **Multi-Core Random Forest Training & Calibration:**
   - Evaluated `RandomForest` configurations across 10 CPU threads (`150` trees depth `14` vs `220` trees depth `16`).
   - Winning model (`220` trees, `maxDepth = 16`) achieved **95.20% Holdout Accuracy** and **0.9920 ROC-AUC** on 100,000 unseen URLs (detailed in [`logs/training_report.md`](file:///Users/aryaayyappahalambi/Desktop/phishguard-desktop/logs/training_report.md)).
   - `WekaLocalClassifier` blends the Random Forest probability (`45%`) with deterministic lexical risk (`55%`) and hard-protections for raw IPv4 hosts, `@` in authority, Punycode, and brand spoofing, achieving **15 / 15 (100%)** on the real-world URL verification suite.

### Retraining Locally (Zero External API Credits)

```bash
cd phishguard-desktop
chmod +x train_overnight.sh

# Fast 5,000-URL dry-run verification:
./train_overnight.sh --dry-run

# Full 500,000-URL training & benchmark run:
caffeinate -i ./train_overnight.sh
```

---

## 5. Database Schema (`sql/schema.sql`)

Three normalized InnoDB tables in `phishguard_db`:
- **`users`**: `user_id` (PK), `username`, `email`, `role`, `created_at`
- **`blacklist`**: `blacklist_id` (PK), `domain`, `reason`, `added_by` (FK → `users.user_id`), `created_at`
- **`scan_history`**: `scan_id` (PK), `url`, `source_type`, `detection_engine`, `risk_score`, `status_mark`, `lexical_telemetry`, `scanned_at`

Initialize MySQL (optional—app automatically falls back to in-memory storage if offline):
```bash
mysql -u root -p < sql/schema.sql
```

---

## 6. Quick Start & Usage

### Launch Desktop Application
```bash
git clone https://github.com/arya-ayyappa-halambi/PhishGuard-Desktop.git
cd PhishGuard-Desktop
chmod +x run.sh
./run.sh
```

### Run Headless Engine Verification
```bash
java -Djava.awt.headless=true -cp "target/classes:lib/*" com.phishguard.EngineVerificationRunner
```

### Key Workflows in the Application
1. **Tab 1 — Threat Scanner:** Paste any URL or SMS/email message (`Cmd+V`, `Ctrl+V`, or `Paste & Check`), inspect the McAfee-style Site Safety Card, Threat Risk Meter, Security Findings, and 12-Feature Telemetry Tiles. Switch `Role` to `ADMIN` to unlock blacklist management.
2. **Tab 2 — Threat Audit Log:** Filter persisted scans by `SAFE` / `SUSPICIOUS` / `PHISHING`, delete entries, or export `phishguard_audit_report.csv`.
3. **Tab 3 — Blacklist & Batch Scanner:** Add/remove blocked domains in real time or import a `.txt` URL list (e.g., `sample_data/sample_urls.txt`) for bulk triage.
4. **Tab 4 — Safe Search & Link Guard:** Enter a search query (e.g., `java cybersecurity`) or webpage URL to view live links annotated with **`✔ SAFE`**, **`⚠ CAUTION`**, and **`✘ PHISHING`** tick badges, and verify any link before opening it in your browser.
