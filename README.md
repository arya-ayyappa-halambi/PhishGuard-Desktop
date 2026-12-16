# PhishGuard Desktop

<p align="center">
  <img src="https://img.shields.io/badge/Language-100%25%20Pure%20Java%2017-blue?style=for-the-badge&logo=openjdk" alt="Java 17">
  <img src="https://img.shields.io/badge/ML%20Engine-Weka%203.8.7%20RandomForest-orange?style=for-the-badge" alt="Weka 3.8.7">
  <img src="https://img.shields.io/badge/Dataset-500%2C000%2B%20URLs-teal?style=for-the-badge" alt="500k URLs">
  <img src="https://img.shields.io/badge/Database-MySQL%209.1%20%2B%20In--Memory-blue?style=for-the-badge&logo=mysql" alt="MySQL 9.1">
</p>

**PhishGuard Desktop** is a **100% Pure Java 17** enterprise-grade, offline-capable, Machine Learning-powered **Phishing URL & Scam Message Triage System**. Built with zero runtime Python or JavaScript dependencies, it combines a 3-tier hybrid detection engine, a 500,000-URL trained Weka Random Forest model, live background clipboard monitoring, a built-in Pure-Java Safe Search & Link Guard browser, and MySQL persistence with automatic in-memory fallback.

---

## 1. How the Entire System Works (End-to-End Flow)

Every URL or suspicious SMS/email message enters PhishGuard through one of **five entry points**:
1. **Manual Scanner (Tab 1):** Single URL or SMS/Email Message text (`Paste & Check` or `Check Link Safety`).
2. **Background Clipboard Monitor (`ClipboardWatcherThread`):** Automatically intercepts copied links every `800ms`.
3. **Built-in Safe Search Browser (Tab 4):** Live web search results and webpage links annotated with inline safety ticks.
4. **Batch File Ingestion (Tab 3):** Bulk `.txt` URL lists processed via `BufferedReader`.
5. **Local Browser Protection Proxy (`127.0.0.1:8888`):** Optional pure-Java HTTP/HTTPS proxy for external browsers.

Regardless of entry point, every input follows the same unified pipeline:
1. Wrapped in a **`ScannableItem`** (`UrlSubmission` or `MessageSubmission`).
2. `extractTargetUrl()` isolates and validates the URL (or throws `InvalidUrlException`).
3. **`HybridThreatEngine`** runs the 3-tier classification:
   - **Tier 1:** Instant $O(1)$ check against **`BlacklistDAO`** (domains + subdomains).
   - **Tier 2:** **`SafeBrowsingApiClassifier`** queries Google Safe Browsing v4 via Java `HttpClient` (gracefully skips to Tier 3 when `DEMO` or offline).
   - **Tier 3:** **`WekaLocalClassifier`** extracts **22 lexical & structural features** and runs the serialized **`RandomForest`** model (`models/phishing_rf.model`) + calibrated risk scoring.
4. Produces an immutable **`ScanResult`** containing the verdict (`SAFE`, `SUSPICIOUS`, `PHISHING`), unambiguous confidence meaning (`getConfidenceMeaningLabel()`), and human-readable security findings (`getTopRiskIndicators()`).
5. Persists the audit record to MySQL via **`ScanHistoryDAO`** (with automatic in-memory fallback if MySQL is offline) and updates the Swing UI safely on the Event Dispatch Thread (`SwingUtilities.invokeLater()`).

---

## 2. How Phishing, Scam & Spam Messages Are Detected

### Extracting Links from SMS / Email / Scam Text (`MessageSubmission`)
When a user submits a full SMS or email body (for example: *"URGENT: Your account is suspended. Verify at https://chase-online-reactivation.biz/account"*):
- `MessageSubmission.extractTargetUrl()` applies regex `https?://\S+` (case-insensitive) to isolate the embedded URL and strips trailing punctuation (`.,;!?) ]`).
- If no protocol is present, a secondary domain-pattern regex (`[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`) extracts the domain and normalizes it with `https://`.
- If no candidate URL exists, it throws `InvalidUrlException` with a clear validation message.

### Verdict Thresholds & Confidence Meaning (`ScanResult`)
- **`SAFE` (`riskScore < 0.40`):** Reports **Safety Confidence** = `(1 - riskScore) * 100%` (e.g., `97.4% Safe Confidence (2.6% Threat Risk)`).
- **`SUSPICIOUS` (`0.40 <= riskScore < 0.75`):** Reports **Suspicious Risk** (e.g., `58.0% Suspicious Risk (Caution Advised)`).
- **`PHISHING` (`riskScore >= 0.75`, `PHISHING_THRESHOLD = 0.75`):** Reports **Phishing Confidence** (e.g., `91.6% Phishing Confidence (High Threat)`).

---

## 3. Machine Learning Model, Dataset & Calibration

### Model Used: Weka `RandomForest` (22 Features)
- **Library:** `nz.ac.waikato.cms.weka:weka-stable:3.8.7` (pure Java, in-process inference `< 1 ms` per URL).
- **Algorithm:** Ensemble **Random Forest** (`220` decision trees, `maxDepth = 16`, trained multi-threaded across all CPU cores).
- **Self-Healing Startup (`ModelTrainer`):** On first launch, if `models/phishing_rf.model` is missing, `ModelTrainer` automatically generates a baseline dataset and trains/serializes the model so the app never fails to start.

### 22-Feature Engineering Specification (`UrlFeatureExtractor`)

| # | Feature Name | Security Signal & Purpose |
| :-: | :--- | :--- |
| 1 | `NumDots` | Total `.` count; phishing domains often chain subdomains (`a.b.c.d.xyz`). |
| 2 | `SubdomainLevel` | Subdomain depth adjusted for multi-part ccTLDs (`.ac.in`, `.co.uk`). |
| 3 | `PathLevel` | Number of directory segments in the URL path. |
| 4 | `UrlLength` | Total character length of the URL. |
| 5 | `NumDash` | Total `-` characters across the URL. |
| 6 | `NumDashInHostname` | Hyphens inside the hostname only (e.g., `paypal-verify-login.com`). |
| 7 | `AtSymbol` | `1` **only** if `@` appears in the URL **authority** (`user@host` credential trap); ignores `@` in paths like `medium.com/@author`. |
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
| 19 | `BrandSpoofInHost` | `1` if sensitive brand keywords (`paypal`, `chase`, `appleid`, etc.) appear in hyphenated/multi-subdomain hosts. |
| 20 | `SensitivePathTokens` | Count of high-risk path tokens (`login`, `verify`, `wallet`, `banking`, etc.). |
| 21 | `DoubleSlashInPath` | `1` if `//` appears inside the path (open-redirect obfuscation). |
| 22 | `PathToUrlRatio` | Ratio of path length to total URL length. |

### 500,000-URL Training Pipeline (`DatasetFetcher` + `OvernightModelTrainer`)
1. **Open-Source Data Sources (500,000 Balanced URLs):**
   - **250,000 Benign URLs:** Fetched from **Tranco Top 1M** (`tranco-list.eu`) and procedurally augmented with realistic subdomains, multi-segment paths, underscores, hyphens, `@username` profiles, file extensions, and query parameters so deep legitimate URLs are never falsely flagged.
   - **250,000 Phishing / Malicious URLs:** Fetched and deduplicated from **OpenPhish**, **URLhaus (abuse.ch)**, and **Phishing.Database**.
2. **Parallel Extraction & Evaluation:**
   - Java `ForkJoinPool` extracted all 500,000 22-feature vectors in `0.56s`, split **80% Training (400,000)** / **20% Holdout Test (100,000)**.
   - Winning model achieved **95.20% Holdout Accuracy** and **0.9920 ROC-AUC** (full report saved in [`logs/training_report.md`](file:///Users/aryaayyappahalambi/Desktop/phishguard-desktop/logs/training_report.md)).
3. **Hybrid Probability Calibration (`WekaLocalClassifier`):**
   - Combines ML probability (`45%`) with deterministic lexical risk (`55%`).
   - Hard overrides trigger for raw IPv4 hosts, `@` in authority, Punycode, brand-spoof patterns, and suspicious TLDs.
   - Canonical trusted domains (`youtube.com`, `google.com`, `github.com`, `wikipedia.org`, `bmsce.ac.in`, etc.) without credential/obfuscation traps are calibrated to `96.5%+ Safe`.

---

## 4. How Background Clipboard Access & 1-Click Paste Work

### Live Daemon Clipboard Monitor (`ClipboardWatcherThread`)
- **System Clipboard Access:** Uses Java AWT `Toolkit.getDefaultToolkit().getSystemClipboard()` and checks `clipboard.isDataFlavorAvailable(DataFlavor.stringFlavor)` every `800ms`.
- **Clean Start / Stop Lifecycle:** Controlled by a thread-safe `volatile boolean running` flag with `startMonitoring()`, `stopMonitoring()`, and `isMonitoring()` methods—wired to the **Protection: ON / PAUSED** button on `ThreatStatusBanner` and **Pause / Resume** on `FloatingStatusBadge`.
- **Deduplication & Silent Filtering:** Tracks `lastAnalyzedUrl` so copying the same URL repeatedly does not trigger duplicate scans, and silently ignores non-URL clipboard text without annoying popups.
- **Thread-Safe UI Updates:** Dispatches all UI updates onto the Swing Event Dispatch Thread using `SwingUtilities.invokeLater(...)`.

### Native macOS `Cmd+V` & `Paste & Check`
- `MainFrame` enables `apple.laf.useScreenMenuBar` and registers a native `Edit` menu (`DefaultEditorKit.PasteAction` / `CopyAction` / `CutAction`) plus `InputMap` bindings for `Cmd+V` (macOS), `Ctrl+V` (Windows/Linux), right-click context menus, and `Alt+V` (`Paste & Check`).

---

## 5. How the Built-In Pure-Java Safe Browser & Proxy Work

### Tab 4 — Safe Search & Link Guard (`SafeBrowserPanel`)
Provides **McAfee WebAdvisor-style inline link ticks** inside a **100% Pure Java** interface—with zero browser extensions or network configuration required:
1. **Live Search or URL Loading:** Type any search query (e.g., `youtube` or `java cybersecurity`) or direct URL (`https://...`). For search queries, `SafeBrowserPanel` fetches DuckDuckGo HTML results via `java.net.http.HttpClient`, unwraps `uddg=` redirect links, and extracts unique outbound links.
2. **Inline Safety Tick Marks:** Every link is classified through `HybridThreatEngine` and rendered in an HTML `JEditorPane` with color-coded badges next to each result:
   - **`✔ SAFE (96.5%)`** (Deep Green `#1B5E20`)
   - **`⚠ CAUTION (58.0%)`** (Amber `#E65100`)
   - **`✘ PHISHING (93.9%)`** (Crimson Red `#B71C1C`)
3. **Pre-Open Link Guard:** Clicking any link triggers a `HyperlinkEvent`, re-verifies the URL, logs the check to Tab 2, and displays a confirmation dialog (**"Open in Browser"** vs **"Stay Safe (Do Not Open)"**) before opening in your default OS browser via `Desktop.getDesktop().browse(URI)`.

### Optional Pure-Java Browser Protection Proxy (`BrowserProtectionProxy`)
- Controlled from Tab 4's **`Browser Proxy: OFF / ON (8888)`** toggle.
- Runs a `ServerSocket` on `127.0.0.1:8888` with a cached `ExecutorService` thread pool to intercept external browser `HTTP` and `HTTPS CONNECT` traffic:
  - Filters trusted infrastructure domains (`.google.com`, `.apple.com`, `.microsoft.com`, `.github.com`, etc.).
  - Uses an `AtomicBoolean promptOpen` single-prompt lock so concurrent background requests never stack multiple popups.
  - Serves a pure-Java HTML warning page (`403 Forbidden`) for dangerous HTTP links and a single confirmation dialog for confirmed `PHISHING` HTTPS hosts.

---

## 6. Software Architecture & Engineering Design

### Object-Oriented & Java Engineering Highlights
- **Encapsulation & Constants:** All model fields are `private` with getters/setters; overloaded constructors in `ScanResult` and `ScannableItem`; `public static final double PHISHING_THRESHOLD = 0.75;` and synchronized `totalScansInSession`.
- **Inheritance & Polymorphism:**
  - `ScannableItem` (abstract) → `UrlSubmission`, `MessageSubmission`
  - `User` (abstract) → `StandardUser`, `AdminUser` (role-based `canManageBlacklist()`)
  - `ThreatClassifier` (interface) → `WekaLocalClassifier`, `SafeBrowsingApiClassifier`, `HybridThreatEngine`
- **Collections, Generics & Exceptions:**
  - Generic `Repository<T>` interface (`save`, `findById`, `findAll`, `update`, `deleteById`) implemented by `ScanHistoryDAO` and `BlacklistDAO`.
  - `ArrayList<ScanResult>`, `ConcurrentSkipListSet<String>` ($O(1)$ blacklist lookups), `ConcurrentHashMap`.
  - Custom exceptions: `InvalidUrlException`, `EmptyBatchFileException`, `DatabaseOperationException`.
- **Database Persistence & Offline Resilience:**
  - Normalized MySQL schema ([`sql/schema.sql`](file:///Users/aryaayyappahalambi/Desktop/phishguard-desktop/sql/schema.sql)) with `users`, `blacklist`, and `scan_history` tables and foreign keys.
  - Thread-safe `DBConnection` singleton reading `src/main/resources/db.properties` with `PreparedStatement` CRUD and automatic in-memory fallback when MySQL is offline.
- **File I/O & Pure-Java 2D Graphics:**
  - `BufferedReader` for bulk `.txt` URL scanning (`BatchScanService`) and `BufferedWriter` for RFC 4180 CSV export (`phishguard_audit_report.csv`).
  - Custom Java 2D `VectorIcon` (anti-aliased vector shields, ticks, crosses) and `ThreatGaugeBar` (0–100% risk meter) with zero external UI libraries.

---

## 7. Quick Start, Testing & Retraining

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

### Retrain the 500,000-URL ML Model Locally (0 External Credits)
```bash
chmod +x train_overnight.sh
./train_overnight.sh --dry-run          # Fast 5,000-URL verification
caffeinate -i ./train_overnight.sh      # Full 500,000-URL production training
```

### Optional MySQL Setup
```bash
mysql -u root -p < sql/schema.sql
```
Configure connection settings in [`src/main/resources/db.properties`](file:///Users/aryaayyappahalambi/Desktop/phishguard-desktop/src/main/resources/db.properties).
