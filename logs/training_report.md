# PhishGuard Desktop — ML Training & Evaluation Report

**Generated:** 2026-12-07 23:53:30
**Execution Mode:** Local Java 17 + Weka 3.8.7 (0 AI Credits Used)
**Total Pipeline Duration:** 87.88 seconds
**Output Model:** `models/phishing_rf.model` (57083.0 KB)

---

## 1. Dataset Summary
- **Legitimate URLs:** 250,000 (Tranco Top 1M + realistic path/query augmentation)
- **Phishing / Malicious URLs:** 250,000 (OpenPhish, URLhaus, Phishing.Database)
- **80/20 Split:** 400,000 Training | 100,000 Unseen Holdout Test

---

## 2. Winning Model Configuration
- **Algorithm:** Weka `RandomForest` (22 Lexical & Structural Features)
- **Trees (`numIterations`):** 220
- **Max Depth:** 16

---

## 3. Holdout Test Set Metrics (Unseen Data)
| Metric | Value |
| :--- | :--- |
| **Overall Accuracy** | **95.20%** |
| **Phishing Precision** | 95.95% |
| **Phishing Recall (Detection Rate)** | 94.38% |
| **F1-Score** | 95.16% |
| **ROC-AUC** | **0.9920** |
| **False Positive Rate (FPR)** | **3.98%** |

### Confusion Matrix
| Actual \ Predicted | Legitimate | Phishing |
| :--- | :---: | :---: |
| **Legitimate** | 48029 | 1992 |
| **Phishing** | 2809 | 47170 |

---

## 4. Real-World Benchmark Verification Suite
| Status | URL | Expected | Actual | Risk Score | Engine |
| :--- | :--- | :--- | :--- | :---: | :--- |
| PASS | `https://www.google.com/search?q=java+swing` | SAFE | SAFE | 2.8% | LOCAL_ML |
| PASS | `https://www.youtube.com/watch?v=e6d5SoPpR_8` | SAFE | SAFE | 4.4% | LOCAL_ML |
| FAIL | `https://github.com/arya-ayyappa-halambi/PhishGuard-Desktop/blob/main/README.md` | SAFE | SUSPICIOUS | 55.3% | LOCAL_ML |
| PASS | `https://en.wikipedia.org/wiki/Transport_Layer_Security` | SAFE | SAFE | 4.1% | LOCAL_ML |
| FAIL | `https://medium.com/@author/building-secure-java-apps-1234` | SAFE | SUSPICIOUS | 45.0% | LOCAL_ML |
| PASS | `https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1?keywords=laptop&sr=8-1` | SAFE | SAFE | 1.0% | LOCAL_ML |
| PASS | `https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs/edit?usp=sharing` | SAFE | SAFE | 8.7% | LOCAL_ML |
| PASS | `https://www.bmsce.ac.in/academics/computer-science` | SAFE | SAFE | 6.5% | LOCAL_ML |
| PASS | `https://www.ox.ac.uk/admissions` | SAFE | SAFE | 10.4% | LOCAL_ML |
| PASS | `https://mysite.xyz/home` | SUSPICIOUS | SUSPICIOUS | 72.4% | LOCAL_ML |
| PASS | `http://192.168.1.1/admin/login.php` | PHISHING | PHISHING | 91.6% | LOCAL_ML |
| PASS | `https://google.com@evil-login-portal.com/auth` | PHISHING | PHISHING | 90.1% | LOCAL_ML |
| PASS | `https://login.secure.paypal-verify-account.xyz/update` | PHISHING | PHISHING | 99.0% | LOCAL_ML |
| PASS | `https://paypal-login-security.account-update.xyz/verify` | PHISHING | PHISHING | 100.0% | BLACKLIST |
| PASS | `https://chase-online-reactivation.biz/account` | PHISHING | PHISHING | 100.0% | BLACKLIST |
