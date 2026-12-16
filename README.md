# PhishGuard Desktop

<p align="center">
  <img src="https://img.shields.io/badge/Java-17%2B-blue?style=for-the-badge&logo=openjdk" alt="Java 17+">
  <img src="https://img.shields.io/badge/ML-Weka%203.8.7%20RandomForest-orange?style=for-the-badge" alt="Weka 3.8.7">
  <img src="https://img.shields.io/badge/Features-22%20Lexical%20Signals-teal?style=for-the-badge" alt="22 Features">
  <img src="https://img.shields.io/badge/Database-MySQL%209.1-blue?style=for-the-badge&logo=mysql" alt="MySQL 9.1">
</p>

**PhishGuard Desktop** is an enterprise-grade, offline-capable, Machine Learning-powered **Phishing URL & Scam Message Triage System** built purely in **Java 17** with zero runtime Python dependencies. It delivers sub-millisecond threat classification by combining an $O(1)$ synchronized domain blacklist, Google Safe Browsing v4 threat intelligence, and an on-device **22-feature Weka Random Forest** classifier.

---

## 1. Executive Overview & Product Capabilities

- **3-Tier Hybrid Threat Engine (`HybridThreatEngine`):**
  1. **Tier 1 — Enterprise Domain Blacklist (`BLACKLIST`):** $O(1)$ in-memory `HashSet` lookup synchronized with MySQL (`blacklist` table) for instant zero-latency blocking of known malicious hosts and subdomains.
  2. **Tier 2 — Cloud Threat Intelligence (`CLOUD_API`):** Direct REST integration with Google Safe Browsing v4 via Java `java.net.http.HttpClient`, with automatic offline failover.
  3. **Tier 3 — Local Machine Learning (`LOCAL_ML`):** In-process Weka `RandomForest` evaluating **22 lexical & structural URL features** with calibrated probability scoring (`SAFE` 0–39%, `SUSPICIOUS` 40–74%, `PHISHING` 75–100%).
- **1-Click Per-Link Triage & Native macOS Support:**
  - **`Paste & Check`** pulls the active clipboard link and runs full triage in one click.
  - Full native `Cmd+V` / `Ctrl+V` / `Alt+V` shortcuts and right-click context menus.
- **Live Background Clipboard Auto-Scanner (`ClipboardWatcherThread`):**
  - Daemon thread polling the system clipboard every `800ms` with `Start` / `Stop` controls on both the top banner and the always-on-top corner `FloatingStatusBadge`.
  - Extracts URLs (`https?://\S+`) from copied SMS, email, or chat messages, deduplicates consecutive copies, and ignores non-URL text silently.
- **Explainable Forensics & Telemetry:**
  - Displays human-readable **Threat Assessment & Reasons** alongside a **12-Feature Lexical Telemetry Grid** (with anomaly highlighting).
- **Dual Persistence & Batch Operations:**
  - MySQL JDBC CRUD (`ScanHistoryDAO`, `BlacklistDAO`) with automatic concurrent in-memory fallback when MySQL is offline.
  - Role-based access control (`USER` vs `ADMIN`) for domain blacklist management, `.txt` bulk URL ingestion, and RFC 4180 CSV audit export.

---

## 2. System Architecture

```
                         ┌───────────────────────────────┐
                         │   Input / Clipboard / Batch   │
                         │ (UrlSubmission / MessageText) │
                         └───────────────┬───────────────┘
                                         │
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│                            HybridThreatEngine                                   │
│                                                                                 │
│  [Tier 1] BlacklistDAO (O(1) HashSet + MySQL) ──(Match)──▶ 100% PHISHING        │
│       │ (Miss)                                                                  │
│       ▼                                                                         │
│  [Tier 2] SafeBrowsingApiClassifier (HttpClient) ─(Match)─▶ 98% PHISHING        │
│       │ (Offline / Clean / DEMO)                                                │
│       ▼                                                                         │
│  [Tier 3] WekaLocalClassifier (22-Feature RandomForest) ──▶ Calibrated Verdict  │
└────────────────────────────────────────┬────────────────────────────────────────┘
                                         │
            ┌────────────────────────────┼────────────────────────────┐
            ▼                            ▼                            ▼
  ┌───────────────────┐      ┌───────────────────────┐      ┌──────────────────┐
  │ ThreatStatusBanner│      │  FloatingStatusBadge  │      │  ScanHistoryDAO  │
  │  & Scanner UI     │      │ (Always-on-Top Pill)  │      │ (MySQL + Memory) │
  └───────────────────┘      └───────────────────────┘      └──────────────────┘
```

---

## 3. 22-Feature Engineering Specification (`UrlFeatureExtractor`)

| # | Feature Name | Description & Security Rationale |
| :-: | :--- | :--- |
| 1 | `NumDots` | Total `.` characters; phishing URLs often chain subdomains (`a.b.c.d.xyz`). |
| 2 | `SubdomainLevel` | Subdomain depth adjusted for multi-part ccTLDs (`.ac.in`, `.co.uk`). |
| 3 | `PathLevel` | Number of directory segments in the URL path. |
| 4 | `UrlLength` | Total character length of the URL. |
| 5 | `NumDash` | Total `-` characters across the URL. |
| 6 | `NumDashInHostname` | Hyphens inside the hostname only (e.g., `paypal-verify-login.com`). |
| 7 | `AtSymbol` | `1` only if `@` appears in the **authority** (`user@host` credential trap); ignores `@` in paths like `medium.com/@author`. |
| 8 | `TildeSymbol` | Presence of `~` often used in compromised shared-hosting paths. |
| 9 | `NumUnderscore` | Total `_` characters in the URL. |
| 10 | `NumPercent` | Count of `%` hex-encoding characters used to obfuscate payloads. |
| 11 | `NumQueryComponents` | Number of query string parameters (`&` separated). |
| 12 | `IpAddress` | `1` if the host is a raw IPv4 address (`http://192.168.1.1/...`). |
| 13 | `HostnameLength` | Character length of the hostname. |
| 14 | `HostnameEntropy` | Shannon entropy of the hostname to detect DGA / randomized domains. |
| 15 | `DigitRatioInHost` | Proportion of numeric digits in the hostname. |
| 16 | `IsHttps` | `1` if TLS (`https://`) is used, `0` for plain HTTP. |
| 17 | `SuspiciousTld` | `1` for high-abuse TLDs (`.xyz`, `.top`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.icu`, `.cc`, `.work`). |
| 18 | `IsPunycode` | `1` if `xn--` homograph encoding is present. |
| 19 | `BrandSpoofInHost` | `1` if sensitive brand keywords appear in hyphenated/multi-subdomain hosts. |
| 20 | `SensitivePathTokens` | Count of high-risk path tokens (`login`, `verify`, `wallet`, `banking`, etc.). |
| 21 | `DoubleSlashInPath` | `1` if `//` appears inside the path (open-redirect obfuscation). |
| 22 | `PathToUrlRatio` | Ratio of path length to total URL length. |

---

## 4. Large-Scale Overnight ML Training Pipeline

PhishGuard includes a **100% local, zero-credit** training and benchmarking pipeline (`OvernightModelTrainer` + `DatasetFetcher`) that trains on **500,000+ balanced URLs** from open-source threat intelligence and web corpora.

### Open-Source Data Sources
- **Legitimate URLs (250,000+):** [Tranco Top 1M](https://tranco-list.eu) domain ranking combined with realistic path, query, `@username`, and documentation URL structures.
- **Phishing & Malicious URLs (250,000+):**
  - [OpenPhish](https://openphish.com) live phishing feed
  - [URLhaus (abuse.ch)](https://urlhaus.abuse.ch) active malicious URLs
  - [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) active phishing URLs

### Training & Evaluation Workflow
1. **Fetch & Balance:** Downloads feeds into `data/raw/`, deduplicates, and builds a 50/50 balanced corpus.
2. **Parallel Extraction:** Uses Java `ForkJoinPool` across all CPU cores to compute all 22 features.
3. **80/20 Holdout Split & Grid Search:** Evaluates multi-threaded `RandomForest` models (`150` and `250` trees) on 100,000 unseen holdout URLs, optimizing for **ROC-AUC** and **False Positive Rate < 0.5%**.
4. **Automated Benchmark & Reporting:** Runs a real-world URL verification suite and saves results to [`logs/training_report.md`](file:///Users/aryaayyappahalambi/Desktop/phishguard-desktop/logs/training_report.md) and `logs/training_report.txt`.

### Running Overnight Training Locally
```bash
cd phishguard-desktop
chmod +x train_overnight.sh

# Fast 5,000-URL dry-run verification (~5 seconds):
./train_overnight.sh --dry-run

# Full 500,000-URL production overnight run (keeps Mac awake until complete):
caffeinate -i ./train_overnight.sh
```

---

## 5. Quick Start (Desktop Application)

### Prerequisites
- **Java Development Kit (JDK):** Version 17 or higher.
- **MySQL (Optional):** Version 8.0+ / 9.x. If MySQL is offline, PhishGuard automatically operates in standalone in-memory mode.

### Launch GUI (Includes Local Extension Bridge on `127.0.0.1:8765`)
```bash
git clone https://github.com/arya-ayyappa-halambi/PhishGuard-Desktop.git
cd PhishGuard-Desktop
chmod +x run.sh
./run.sh
```

### Load the McAfee-Style Browser Extension (Chrome / Brave / Edge)
1. Keep **PhishGuard Desktop** running (`./run.sh`).
2. Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`).
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select `phishguard-desktop/browser-extension`.
5. Search on Google or browse any website—you will see inline **✔ / ⚠ / ✖** safety ticks next to links, a toolbar safety badge, and automatic blocking (`warning.html`) on phishing links!

### Run Headless Engine Diagnostics
```bash
java -Djava.awt.headless=true -cp "target/classes:lib/*" com.phishguard.EngineVerificationRunner
```

### Optional MySQL Setup
```bash
mysql -u root -p < sql/schema.sql
```
Configure credentials in [`src/main/resources/db.properties`](file:///Users/aryaayyappahalambi/Desktop/phishguard-desktop/src/main/resources/db.properties).

---

## 6. Package Structure

```
com.phishguard
├── dao/          # DBConnection, Repository<T>, ScanHistoryDAO, BlacklistDAO
├── exception/    # InvalidUrlException, EmptyBatchFileException, DatabaseOperationException
├── model/        # ScannableItem, UrlSubmission, MessageSubmission, ScanResult, User, AdminUser, StandardUser
├── service/      # ThreatClassifier, HybridThreatEngine, WekaLocalClassifier, SafeBrowsingApiClassifier, ClipboardWatcherThread, BatchScanService
├── ui/           # MainFrame, ThreatStatusBanner, FloatingStatusBadge, ThreatScannerPanel, AuditLogPanel, BlacklistManagementPanel, VectorIcon
└── util/         # UrlFeatureExtractor (22 features), ModelTrainer, DatasetFetcher, OvernightModelTrainer
```
