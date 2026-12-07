package com.phishguard.util;

import java.net.URI;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Extracts 12 cybersecurity lexical features from candidate URLs:
 * 1. NumDots
 * 2. SubdomainLevel
 * 3. PathLevel
 * 4. UrlLength
 * 5. NumDash
 * 6. NumDashInHostname
 * 7. AtSymbol (in authority/userinfo, not path like @username)
 * 8. TildeSymbol
 * 9. NumUnderscore
 * 10. NumPercent
 * 11. NumQueryComponents
 * 12. IpAddress (Binary 1/0)
 *
 * Also computes calibrated domain-level signals for explainable threat indicators.
 */
public class UrlFeatureExtractor {

    private static final Pattern IP_PATTERN = Pattern.compile(
            "^(\\d{1,3}\\.){3}\\d{1,3}(:\\d+)?$"
    );

    private static final Set<String> HIGH_RISK_TLDS = new HashSet<>(Arrays.asList(
            ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".monster", ".cc"
    ));

    private static final Set<String> SENSITIVE_BRAND_KEYWORDS = new HashSet<>(Arrays.asList(
            "paypal", "appleid", "icloud", "wellsfargo", "bankofamerica", "chase", "citibank",
            "metamask", "coinbase", "binance", "microsoft", "office365", "netflix", "amazon",
            "verify-account", "account-update", "secure-login", "signin-verify", "wallet-recover"
    ));

    public static class LexicalFeatures {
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

        // Contextual security signals
        public boolean isHttps;
        public boolean hasSuspiciousTld;
        public boolean isPunycode;
        public boolean hasBrandSpoofPattern;
        public String hostName = "";

        public double[] toArray() {
            return new double[]{
                    numDots,
                    subdomainLevel,
                    pathLevel,
                    urlLength,
                    numDash,
                    numDashInHostname,
                    atSymbol,
                    tildeSymbol,
                    numUnderscore,
                    numPercent,
                    numQueryComponents,
                    ipAddress
            };
        }

        @Override
        public String toString() {
            return String.format(
                    "Dots:%.0f | Subdomains:%.0f | PathDepth:%.0f | Len:%.0f | Dash:%.0f | HostDash:%.0f | @:%.0f | ~:%.0f | _:%.0f | %%:%.0f | QueryVars:%.0f | IPv4:%.0f",
                    numDots, subdomainLevel, pathLevel, urlLength, numDash, numDashInHostname,
                    atSymbol, tildeSymbol, numUnderscore, numPercent, numQueryComponents, ipAddress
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
        f.isPunycode = url.toLowerCase().contains("xn--");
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

            // Only flag '@' as a credential trap if it appears in the authority (user@host),
            // NOT in the path (e.g., https://youtube.com/@channel or https://medium.com/@author)
            String rawAuthority = uri.getRawAuthority();
            f.atSymbol = (rawAuthority != null && rawAuthority.contains("@")) ? 1.0 : 0.0;

            if (host != null) {
                f.hostName = host.toLowerCase();
                f.numDashInHostname = countOccurrences(host, '-');

                for (String tld : HIGH_RISK_TLDS) {
                    if (f.hostName.endsWith(tld)) {
                        f.hasSuspiciousTld = true;
                        break;
                    }
                }

                // Detect brand spoofing when a sensitive brand keyword appears in a hyphenated or multi-subdomain host
                // (e.g., paypal-login-security.xyz) rather than the canonical domain (paypal.com)
                if (f.numDashInHostname >= 1 || countOccurrences(f.hostName, '.') >= 3) {
                    for (String kw : SENSITIVE_BRAND_KEYWORDS) {
                        if (f.hostName.contains(kw)) {
                            f.hasBrandSpoofPattern = true;
                            break;
                        }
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
            } else {
                f.numDashInHostname = 0.0;
                f.ipAddress = 0.0;
                f.subdomainLevel = 0.0;
            }

            String path = uri.getPath();
            if (path != null && !path.isEmpty()) {
                String[] segments = path.split("/");
                int count = 0;
                for (String s : segments) {
                    if (!s.trim().isEmpty()) count++;
                }
                f.pathLevel = count;
            } else {
                f.pathLevel = 0.0;
            }

            String query = uri.getQuery();
            if (query != null && !query.isEmpty()) {
                String[] params = query.split("&");
                f.numQueryComponents = params.length;
            } else {
                f.numQueryComponents = 0.0;
            }

        } catch (Exception e) {
            // Fallback for malformed URLs
            String authorityPart = url.replaceFirst("^https?://", "");
            int slashIdx = authorityPart.indexOf('/');
            if (slashIdx > 0) authorityPart = authorityPart.substring(0, slashIdx);
            f.atSymbol = authorityPart.contains("@") ? 1.0 : 0.0;
            f.pathLevel = Math.max(0, countOccurrences(url, '/') - 2);
            f.numQueryComponents = countOccurrences(url, '&') + (url.contains("?") ? 1 : 0);
            f.subdomainLevel = Math.max(0, countOccurrences(authorityPart, '.') - 1);
            f.numDashInHostname = countOccurrences(authorityPart, '-');
            f.ipAddress = IP_PATTERN.matcher(authorityPart).find() ? 1.0 : 0.0;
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
