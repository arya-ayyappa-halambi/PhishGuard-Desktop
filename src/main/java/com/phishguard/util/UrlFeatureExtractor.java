package com.phishguard.util;

import java.net.URI;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Extracts 22 pure-Java cybersecurity lexical & structural features from candidate URLs:
 * Core 12 (displayed in UI telemetry tiles):
 *  1. NumDots
 *  2. SubdomainLevel
 *  3. PathLevel
 *  4. UrlLength
 *  5. NumDash
 *  6. NumDashInHostname
 *  7. AtSymbol (authority/userinfo only)
 *  8. TildeSymbol
 *  9. NumUnderscore
 * 10. NumPercent
 * 11. NumQueryComponents
 * 12. IpAddress (Binary 1/0)
 *
 * Extended 10 (used by the 22-feature ML model):
 * 13. HostnameLength
 * 14. HostnameEntropy (Shannon entropy)
 * 15. DigitRatioInHost
 * 16. IsHttps (1/0)
 * 17. SuspiciousTld (1/0)
 * 18. IsPunycode (1/0)
 * 19. BrandSpoofInHost (1/0)
 * 20. SensitivePathTokens (count)
 * 21. DoubleSlashInPath (1/0)
 * 22. PathToUrlRatio
 */
public class UrlFeatureExtractor {

    private static final Pattern IP_PATTERN = Pattern.compile(
            "^(\\d{1,3}\\.){3}\\d{1,3}(:\\d+)?$"
    );

    private static final Set<String> HIGH_RISK_TLDS = new HashSet<>(Arrays.asList(
            ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".monster", ".cc", ".work", ".click", ".link"
    ));

    private static final Set<String> SENSITIVE_BRAND_KEYWORDS = new HashSet<>(Arrays.asList(
            "paypal", "appleid", "icloud", "wellsfargo", "bankofamerica", "chase", "citibank",
            "metamask", "coinbase", "binance", "microsoft", "office365", "netflix", "amazon",
            "verify-account", "account-update", "secure-login", "signin-verify", "wallet-recover"
    ));

    private static final Set<String> RISKY_HOST_KEYWORDS = new HashSet<>(Arrays.asList(
            "torrent", "ztorrent", "utorrent-free", "crack", "keygen", "warez", "nulled",
            "modapk", "free-download", "get-free", "cheat", "airdrop", "claim-reward",
            "pirate", "piratebay", "proxy"
    ));

    private static final String[] SENSITIVE_PATH_WORDS = {
            "login", "signin", "verify", "update", "secure", "account", "confirm", "wallet", "auth", "banking", "password"
    };

    public static class LexicalFeatures {
        // Core 12
        public double numDots;
        public double subdomainLevel;
        public double pathLevel;
        public double urlLength;
        public double numDash;
        public double numDashInHostname;
        public double atSymbol;
        public double tildeSymbol;
        public double numUnderscore;
        public double numPercent;
        public double numQueryComponents;
        public double ipAddress;

        // Extended 10
        public double hostnameLength;
        public double hostnameEntropy;
        public double digitRatioInHost;
        public double isHttpsVal;
        public double suspiciousTldVal;
        public double isPunycodeVal;
        public double brandSpoofVal;
        public double sensitivePathTokens;
        public double doubleSlashInPath;
        public double pathToUrlRatio;

        // Boolean helpers
        public boolean isHttps;
        public boolean hasSuspiciousTld;
        public boolean isPunycode;
        public boolean hasBrandSpoofPattern;
        public boolean hasRiskyHostKeyword;
        public String hostName = "";

        /**
         * Returns the 12 core features for the UI telemetry grid.
         */
        public double[] toArray() {
            return new double[]{
                    numDots, subdomainLevel, pathLevel, urlLength,
                    numDash, numDashInHostname, atSymbol, tildeSymbol,
                    numUnderscore, numPercent, numQueryComponents, ipAddress
            };
        }

        /**
         * Returns all 22 features for Weka ML inference and training.
         */
        public double[] toModelArray() {
            return new double[]{
                    numDots, subdomainLevel, pathLevel, urlLength,
                    numDash, numDashInHostname, atSymbol, tildeSymbol,
                    numUnderscore, numPercent, numQueryComponents, ipAddress,
                    hostnameLength, hostnameEntropy, digitRatioInHost, isHttpsVal,
                    suspiciousTldVal, isPunycodeVal, brandSpoofVal, sensitivePathTokens,
                    doubleSlashInPath, pathToUrlRatio
            };
        }

        @Override
        public String toString() {
            return String.format(
                    "Dots:%.0f | Subdomains:%.0f | PathDepth:%.0f | Len:%.0f | HostLen:%.0f | Entropy:%.2f | IPv4:%.0f",
                    numDots, subdomainLevel, pathLevel, urlLength, hostnameLength, hostnameEntropy, ipAddress
            );
        }
    }

    public static LexicalFeatures extract(String rawUrl) {
        LexicalFeatures f = new LexicalFeatures();
        if (rawUrl == null || rawUrl.isEmpty()) {
            return f;
        }

        String url = rawUrl.trim();
        f.urlLength = url.length();
        f.isHttps = url.toLowerCase().startsWith("https://");
        f.isHttpsVal = f.isHttps ? 1.0 : 0.0;
        f.isPunycode = url.toLowerCase().contains("xn--");
        f.isPunycodeVal = f.isPunycode ? 1.0 : 0.0;
        f.numDots = countOccurrences(url, '.');
        f.numDash = countOccurrences(url, '-');
        f.tildeSymbol = url.contains("~") ? 1.0 : 0.0;
        f.numUnderscore = countOccurrences(url, '_');
        f.numPercent = countOccurrences(url, '%');

        try {
            URI uri = URI.create(url);
            String host = uri.getHost();
            if (host == null && !url.startsWith("http://") && !url.startsWith("https://")) {
                uri = URI.create("http://" + url);
                host = uri.getHost();
            }

            String rawAuthority = uri.getRawAuthority();
            f.atSymbol = (rawAuthority != null && rawAuthority.contains("@")) ? 1.0 : 0.0;

            if (host != null) {
                f.hostName = host.toLowerCase();
                f.hostnameLength = f.hostName.length();
                f.hostnameEntropy = calculateShannonEntropy(f.hostName);
                f.digitRatioInHost = calculateDigitRatio(f.hostName);
                f.numDashInHostname = countOccurrences(host, '-');

                for (String tld : HIGH_RISK_TLDS) {
                    if (f.hostName.endsWith(tld)) {
                        f.hasSuspiciousTld = true;
                        f.suspiciousTldVal = 1.0;
                        break;
                    }
                }

                if (f.numDashInHostname >= 1 || countOccurrences(f.hostName, '.') >= 3) {
                    for (String kw : SENSITIVE_BRAND_KEYWORDS) {
                        if (f.hostName.contains(kw)) {
                            f.hasBrandSpoofPattern = true;
                            f.brandSpoofVal = 1.0;
                            break;
                        }
                    }
                }

                for (String rk : RISKY_HOST_KEYWORDS) {
                    if (f.hostName.contains(rk)) {
                        f.hasRiskyHostKeyword = true;
                        break;
                    }
                }

                if (IP_PATTERN.matcher(host).matches()) {
                    f.ipAddress = 1.0;
                    f.subdomainLevel = 0.0;
                } else {
                    f.ipAddress = 0.0;
                    String[] hostParts = host.split("\\.");
                    if (hostParts.length > 2) {
                        if (hostParts.length > 3 && (hostParts[hostParts.length - 2].equals("ac") ||
                                hostParts[hostParts.length - 2].equals("co") ||
                                hostParts[hostParts.length - 2].equals("gov") ||
                                hostParts[hostParts.length - 2].equals("edu") ||
                                hostParts[hostParts.length - 2].equals("org"))) {
                            f.subdomainLevel = Math.max(0, hostParts.length - 3);
                        } else {
                            f.subdomainLevel = Math.max(0, hostParts.length - 2);
                        }
                    } else {
                        f.subdomainLevel = 0.0;
                    }
                }
            }

            String path = uri.getPath();
            if (path != null && !path.isEmpty()) {
                String lowerPath = path.toLowerCase();
                f.doubleSlashInPath = path.contains("//") ? 1.0 : 0.0;
                f.pathToUrlRatio = f.urlLength > 0 ? (double) path.length() / f.urlLength : 0.0;

                int tokenCount = 0;
                for (String w : SENSITIVE_PATH_WORDS) {
                    if (lowerPath.contains(w)) tokenCount++;
                }
                f.sensitivePathTokens = tokenCount;

                String[] segments = path.split("/");
                int count = 0;
                for (String s : segments) {
                    if (!s.trim().isEmpty()) count++;
                }
                f.pathLevel = count;
            }

            String query = uri.getQuery();
            if (query != null && !query.isEmpty()) {
                f.numQueryComponents = query.split("&").length;
            }

        } catch (Exception e) {
            String authorityPart = url.replaceFirst("^https?://", "");
            int slashIdx = authorityPart.indexOf('/');
            String pathPart = slashIdx > 0 ? authorityPart.substring(slashIdx) : "";
            if (slashIdx > 0) authorityPart = authorityPart.substring(0, slashIdx);

            f.hostName = authorityPart.toLowerCase();
            f.hostnameLength = f.hostName.length();
            f.hostnameEntropy = calculateShannonEntropy(f.hostName);
            f.digitRatioInHost = calculateDigitRatio(f.hostName);
            f.atSymbol = authorityPart.contains("@") ? 1.0 : 0.0;
            f.pathLevel = Math.max(0, countOccurrences(url, '/') - 2);
            f.numQueryComponents = countOccurrences(url, '&') + (url.contains("?") ? 1 : 0);
            f.subdomainLevel = Math.max(0, countOccurrences(authorityPart, '.') - 1);
            f.numDashInHostname = countOccurrences(authorityPart, '-');
            f.ipAddress = IP_PATTERN.matcher(authorityPart).find() ? 1.0 : 0.0;
            f.pathToUrlRatio = f.urlLength > 0 ? (double) pathPart.length() / f.urlLength : 0.0;
        }

        return f;
    }

    public static List<String> generateExplainableIndicators(String url, LexicalFeatures f) {
        List<String> indicators = new ArrayList<>();

        if (f.ipAddress > 0) {
            indicators.add("Raw IPv4 address used instead of domain name");
        }
        if (f.atSymbol > 0) {
            indicators.add("Credential trap: '@' symbol found in URL authority");
        }
        if (f.hasBrandSpoofPattern) {
            indicators.add("Deceptive brand-spoofing pattern detected in hostname");
        }
        if (f.hasRiskyHostKeyword) {
            indicators.add("High-risk download/torrent/malware-associated keyword in hostname");
        }
        if (f.hasSuspiciousTld) {
            indicators.add("High-risk Top-Level Domain (.xyz, .top, .cc, etc.)");
        }
        if (f.isPunycode) {
            indicators.add("Homograph vector: Punycode (xn--) domain encoding");
        }
        if (f.subdomainLevel >= 3) {
            indicators.add(String.format("Excessive subdomain depth (%.0f levels)", f.subdomainLevel));
        }
        if (f.numDashInHostname >= 2) {
            indicators.add(String.format("Multiple hyphens in hostname (%.0f hyphens)", f.numDashInHostname));
        }
        if (f.hostnameEntropy > 3.8) {
            indicators.add(String.format("High hostname entropy (%.2f) suggesting generated domain", f.hostnameEntropy));
        }
        if (!f.isHttps) {
            indicators.add("Unencrypted HTTP transport (missing TLS/HTTPS)");
        }
        if (f.urlLength > 120 && f.numPercent > 4) {
            indicators.add("Long obfuscated URL with heavy percent-encoding");
        }

        if (indicators.isEmpty()) {
            indicators.add("Verified HTTPS protocol and clean domain structure");
            indicators.add("No deceptive lexical or hostname anomalies detected");
        }

        return indicators;
    }

    private static double calculateShannonEntropy(String str) {
        if (str == null || str.isEmpty()) return 0.0;
        Map<Character, Integer> freq = new HashMap<>();
        for (char c : str.toCharArray()) {
            freq.put(c, freq.getOrDefault(c, 0) + 1);
        }
        double entropy = 0.0;
        int len = str.length();
        for (int count : freq.values()) {
            double p = (double) count / len;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    private static double calculateDigitRatio(String str) {
        if (str == null || str.isEmpty()) return 0.0;
        int digits = 0;
        for (char c : str.toCharArray()) {
            if (Character.isDigit(c)) digits++;
        }
        return (double) digits / str.length();
    }

    private static int countOccurrences(String str, char ch) {
        int count = 0;
        for (int i = 0; i < str.length(); i++) {
            if (str.charAt(i) == ch) {
                count++;
            }
        }
        return count;
    }
}
