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
 * 7. AtSymbol
 * 8. TildeSymbol
 * 9. NumUnderscore
 * 10. NumPercent
 * 11. NumQueryComponents
 * 12. IpAddress (Binary 1/0)
 *
 * In addition, produces explainable human-readable threat indicators.
 */
public class UrlFeatureExtractor {

    private static final Pattern IP_PATTERN = Pattern.compile(
            "^(\\d{1,3}\\.){3}\\d{1,3}(:\\d+)?$"
    );

    private static final Set<String> HIGH_RISK_TLDS = new HashSet<>(Arrays.asList(
            ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".cc", ".buzz", ".work",
            ".live", ".info", ".biz", ".rest", ".fit", ".casa", ".monster", ".icu"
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

        // Metadata flags
        public boolean isHttps;
        public boolean hasSuspiciousTld;
        public boolean isPunycode;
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
        f.atSymbol = url.contains("@") ? 1.0 : 0.0;
        f.tildeSymbol = url.contains("~") ? 1.0 : 0.0;
        f.numUnderscore = countOccurrences(url, '_');
        f.numPercent = countOccurrences(url, '%');

        try {
            URI uri = URI.create(url);
            String host = uri.getHost();
            if (host == null) {
                if (!url.startsWith("http://") && !url.startsWith("https://")) {
                    uri = URI.create("http://" + url);
                    host = uri.getHost();
                }
            }

            if (host != null) {
                f.hostName = host.toLowerCase();
                f.numDashInHostname = countOccurrences(host, '-');

                for (String tld : HIGH_RISK_TLDS) {
                    if (f.hostName.endsWith(tld)) {
                        f.hasSuspiciousTld = true;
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
            f.pathLevel = countOccurrences(url, '/') - 2;
            if (f.pathLevel < 0) f.pathLevel = 0;
            f.numQueryComponents = countOccurrences(url, '&') + (url.contains("?") ? 1 : 0);
            f.subdomainLevel = Math.max(0, f.numDots - 1);
            f.numDashInHostname = f.numDash;
            f.ipAddress = IP_PATTERN.matcher(url).find() ? 1.0 : 0.0;
        }

        return f;
    }

    public static List<String> generateExplainableIndicators(String url, LexicalFeatures f) {
        List<String> indicators = new ArrayList<>();

        if (f.ipAddress > 0) {
            indicators.add("Raw IP address used instead of registered domain (credential harvesting vector)");
        }
        if (f.atSymbol > 0) {
            indicators.add("Embedded @ credential delimiter detected in URL structure");
        }
        if (f.hasSuspiciousTld) {
            indicators.add("High-risk / abused Top-Level Domain detected (.xyz, .top, .cc, etc.)");
        }
        if (f.isPunycode) {
            indicators.add("Homograph attack vector: Punycode (xn--) encoding detected");
        }
        if (f.subdomainLevel >= 3) {
            indicators.add(String.format("Excessive subdomain depth (%.0f levels) simulating brand legitimacy", f.subdomainLevel));
        }
        if (f.numDashInHostname >= 2) {
            indicators.add(String.format("High hyphen count in hostname (%.0f hyphens) indicates domain spoofing", f.numDashInHostname));
        }
        if (f.urlLength > 85) {
            indicators.add(String.format("Abnormally long URL length (%d characters) typical of obfuscation", (int) f.urlLength));
        }
        if (f.numPercent > 3) {
            indicators.add(String.format("Extensive URL hex-encoding (%.0f percent symbols)", f.numPercent));
        }
        if (f.numQueryComponents >= 4) {
            indicators.add(String.format("Complex parameter payload (%.0f query variables)", f.numQueryComponents));
        }

        if (indicators.isEmpty()) {
            if (f.isHttps) {
                indicators.add("Verified standard HTTPS hierarchy and benign lexical parameters");
            } else {
                indicators.add("Unencrypted HTTP connection (insecure transport)");
            }
            indicators.add("Standard domain depth with no deceptive lexical anomalies");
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
