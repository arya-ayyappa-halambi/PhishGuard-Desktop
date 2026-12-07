# PhishGuard Desktop — ML Training & Evaluation Report

**Generated:** 2026-12-07 23:48:20
**Execution Mode:** Local Java 17 + Weka 3.8.7 (0 AI Credits Used)
**Total Pipeline Duration:** 8.85 seconds
**Output Model:** `models/phishing_rf.model` (442.7 KB)

---

## 1. Dataset Summary
- **Legitimate URLs:** 2,500 (Tranco Top 1M + realistic path/query augmentation)
- **Phishing / Malicious URLs:** 2,500 (OpenPhish, URLhaus, Phishing.Database)
- **80/20 Split:** 4,000 Training | 1,000 Unseen Holdout Test

---

## 2. Winning Model Configuration
- **Algorithm:** Weka `RandomForest` (22 Lexical & Structural Features)
- **Trees (`numIterations`):** 60
- **Max Depth:** 14

---

## 3. Holdout Test Set Metrics (Unseen Data)
| Metric | Value |
| :--- | :--- |
| **Overall Accuracy** | **99.20%** |
| **Phishing Precision** | 99.39% |
| **Phishing Recall (Detection Rate)** | 98.98% |
| **F1-Score** | 99.19% |
| **ROC-AUC** | **0.9996** |
| **False Positive Rate (FPR)** | **0.59%** |

### Confusion Matrix
| Actual \ Predicted | Legitimate | Phishing |
| :--- | :---: | :---: |
| **Legitimate** | 505 | 3 |
| **Phishing** | 5 | 487 |

---

## 4. Real-World Benchmark Verification Suite
| Status | URL | Expected | Actual | Risk Score | Engine |
| :--- | :--- | :--- | :--- | :---: | :--- |
| PASS | `https://www.google.com/search?q=java+swing` | SAFE | SAFE | 6.9% | LOCAL_ML |
| PASS | `https://www.youtube.com/watch?v=e6d5SoPpR_8` | SAFE | SAFE | 17.0% | LOCAL_ML |
| PASS | `https://github.com/arya-ayyappa-halambi/PhishGuard-Desktop/blob/main/README.md` | SAFE | SAFE | 22.8% | LOCAL_ML |
| PASS | `https://en.wikipedia.org/wiki/Transport_Layer_Security` | SAFE | SAFE | 29.8% | LOCAL_ML |
| PASS | `https://medium.com/@author/building-secure-java-apps-1234` | SAFE | SAFE | 1.0% | LOCAL_ML |
| PASS | `https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1?keywords=laptop&sr=8-1` | SAFE | SAFE | 12.3% | LOCAL_ML |
| FAIL | `https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs/edit?usp=sharing` | SAFE | SUSPICIOUS | 41.4% | LOCAL_ML |
| PASS | `https://www.bmsce.ac.in/academics/computer-science` | SAFE | SAFE | 7.7% | LOCAL_ML |
| PASS | `https://www.ox.ac.uk/admissions` | SAFE | SAFE | 15.0% | LOCAL_ML |
| PASS | `https://mysite.xyz/home` | SUSPICIOUS | SUSPICIOUS | 52.0% | LOCAL_ML |
| PASS | `http://192.168.1.1/admin/login.php` | PHISHING | PHISHING | 91.6% | LOCAL_ML |
| PASS | `https://google.com@evil-login-portal.com/auth` | PHISHING | PHISHING | 86.0% | LOCAL_ML |
| PASS | `https://login.secure.paypal-verify-account.xyz/update` | PHISHING | PHISHING | 93.9% | LOCAL_ML |
| PASS | `https://paypal-login-security.account-update.xyz/verify` | PHISHING | PHISHING | 100.0% | BLACKLIST |
| PASS | `https://chase-online-reactivation.biz/account` | PHISHING | PHISHING | 100.0% | BLACKLIST |
