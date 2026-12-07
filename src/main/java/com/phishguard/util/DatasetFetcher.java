package com.phishguard.util;

import java.io.*;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Fetches, deduplicates, and balances large open-source benign & phishing URL datasets
 * locally with zero AI/API credits.
 */
public class DatasetFetcher {

    private static final String TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip";
    private static final String PHISHING_DB_URL = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt";
    private static final String URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text/";
    private static final String OPENPHISH_URL = "https://openphish.com/feed.txt";

    private static final String[] BENIGN_PATH_WORDS = {
            "about", "docs", "guide", "search", "watch", "wiki", "blog", "news", "support",
            "articles", "products", "dp", "blob", "main", "en-us", "academics", "admissions",
            "computer-science", "downloads", "release-notes", "api", "v2", "reference", "questions",
            "tutorials", "security", "pricing", "features", "overview", "edit", "document", "d"
    };

    private static final String[] BENIGN_FILE_EXTS = {
            "", "", "", "", ".html", ".md", ".pdf", ".aspx", ".jsp"
    };

    private static final String[] BENIGN_QUERY_KEYS = {
            "q", "v", "hl", "ref", "id", "page", "sort", "tab", "usp", "keywords", "sr", "view"
    };

    private static final String[] BENIGN_SUBDOMAINS = {
            "", "", "", "www.", "www.", "docs.", "en.", "support.", "mail.", "portal.", "learn."
    };

    public static class DatasetStats {
        public int rawPhishingFetched;
        public int rawBenignDomainsFetched;
        public int finalPhishingCount;
        public int finalBenignCount;
        public long durationMs;
        public String outputCsvPath;
    }

    public static DatasetStats fetchAndBuildBalancedDataset(int targetPerClass, File outputCsv) throws IOException {
        long start = System.currentTimeMillis();
        DatasetStats stats = new DatasetStats();
        stats.outputCsvPath = outputCsv.getAbsolutePath();

        if (outputCsv.getParentFile() != null && !outputCsv.getParentFile().exists()) {
            outputCsv.getParentFile().mkdirs();
        }

        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        Set<String> phishingUrls = new LinkedHashSet<>();
        System.out.println("[DatasetFetcher] Downloading open-source phishing feeds...");

        fetchLinesIntoSet(client, OPENPHISH_URL, phishingUrls, targetPerClass, true);
        System.out.println("  -> After OpenPhish: " + phishingUrls.size() + " URLs");

        if (phishingUrls.size() < targetPerClass) {
            fetchLinesIntoSet(client, URLHAUS_URL, phishingUrls, targetPerClass, true);
            System.out.println("  -> After URLhaus: " + phishingUrls.size() + " URLs");
        }

        if (phishingUrls.size() < targetPerClass) {
            fetchLinesIntoSet(client, PHISHING_DB_URL, phishingUrls, targetPerClass, true);
            System.out.println("  -> After Phishing.Database: " + phishingUrls.size() + " URLs");
        }

        stats.rawPhishingFetched = phishingUrls.size();

        // Supplement if offline or feeds returned fewer than targetPerClass
        if (phishingUrls.size() < targetPerClass) {
            System.out.println("  -> Supplementing remaining phishing samples with realistic attack patterns...");
            supplementPhishingUrls(phishingUrls, targetPerClass);
        }

        Set<String> benignDomains = new LinkedHashSet<>();
        System.out.println("[DatasetFetcher] Downloading Tranco Top 1M benign domain list...");
        fetchTrancoDomains(client, benignDomains, targetPerClass);
        stats.rawBenignDomainsFetched = benignDomains.size();
        System.out.println("  -> Fetched " + benignDomains.size() + " benign domains.");

        if (benignDomains.size() < Math.min(1000, targetPerClass)) {
            seedFallbackBenignDomains(benignDomains);
        }

        // Expand benign domains with procedurally generated, realistic deep paths/queries
        // so the model generalizes across arbitrary legitimate URL lengths, underscores, dashes, and query params.
        List<String> benignUrls = new ArrayList<>(targetPerClass);
        List<String> domainList = new ArrayList<>(benignDomains);
        Random rng = new Random(42);
        int idx = 0;
        while (benignUrls.size() < targetPerClass && !domainList.isEmpty()) {
            String dom = domainList.get(idx % domainList.size());
            String sub = BENIGN_SUBDOMAINS[rng.nextInt(BENIGN_SUBDOMAINS.length)];
            // Avoid double www.
            if (dom.startsWith("www.") && !sub.isEmpty()) sub = "";

            StringBuilder url = new StringBuilder("https://").append(sub).append(dom);

            int depth = rng.nextInt(5); // 0 to 4 path segments
            if (depth > 0) {
                if (rng.nextInt(10) == 0) {
                    url.append("/@author").append(rng.nextInt(100));
                }
                for (int d = 0; d < depth; d++) {
                    String w = BENIGN_PATH_WORDS[rng.nextInt(BENIGN_PATH_WORDS.length)];
                    if (rng.nextInt(5) == 0) {
                        w = w + "_" + BENIGN_PATH_WORDS[rng.nextInt(BENIGN_PATH_WORDS.length)];
                    } else if (rng.nextInt(4) == 0) {
                        w = w + "-" + (10 + rng.nextInt(990));
                    }
                    url.append("/").append(w);
                }
                url.append(BENIGN_FILE_EXTS[rng.nextInt(BENIGN_FILE_EXTS.length)]);
            }

            int qCount = rng.nextInt(4); // 0 to 3 query params
            if (qCount > 0) {
                url.append("?");
                for (int q = 0; q < qCount; q++) {
                    if (q > 0) url.append("&");
                    String key = BENIGN_QUERY_KEYS[rng.nextInt(BENIGN_QUERY_KEYS.length)];
                    url.append(key).append("=").append("val").append(rng.nextInt(9999));
                }
            }

            benignUrls.add(url.toString());
            idx++;
        }

        List<String> phishingList = new ArrayList<>(phishingUrls);
        Collections.shuffle(phishingList, rng);
        if (phishingList.size() > targetPerClass) {
            phishingList = phishingList.subList(0, targetPerClass);
        }

        Collections.shuffle(benignUrls, rng);

        // Combine & shuffle
        List<String[]> combined = new ArrayList<>(benignUrls.size() + phishingList.size());
        for (String u : benignUrls) {
            combined.add(new String[]{u, "legitimate"});
        }
        for (String u : phishingList) {
            combined.add(new String[]{u, "phishing"});
        }
        Collections.shuffle(combined, rng);

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outputCsv, StandardCharsets.UTF_8))) {
            for (String[] row : combined) {
                writer.write(row[0].replace(",", "%2C") + "," + row[1]);
                writer.newLine();
            }
        }

        stats.finalBenignCount = benignUrls.size();
        stats.finalPhishingCount = phishingList.size();
        stats.durationMs = System.currentTimeMillis() - start;
        return stats;
    }

    private static void fetchLinesIntoSet(HttpClient client, String feedUrl, Set<String> targetSet, int limit, boolean requireHttp) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(feedUrl))
                    .header("User-Agent", "PhishGuard-DatasetFetcher/1.0")
                    .timeout(Duration.ofSeconds(30))
                    .GET()
                    .build();
            HttpResponse<InputStream> resp = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            if (resp.statusCode() == 200) {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(resp.body(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null && targetSet.size() < limit) {
                        String clean = line.trim();
                        if (clean.isEmpty() || clean.startsWith("#")) continue;
                        if (requireHttp && !clean.startsWith("http://") && !clean.startsWith("https://")) {
                            clean = "http://" + clean;
                        }
                        if (clean.length() > 10 && clean.length() < 512) {
                            targetSet.add(clean);
                        }
                    }
                }
            }
        } catch (Exception e) {
            System.out.println("  -> Feed notice (" + feedUrl + "): " + e.getMessage());
        }
    }

    private static void fetchTrancoDomains(HttpClient client, Set<String> domains, int limit) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(TRANCO_ZIP_URL))
                    .header("User-Agent", "PhishGuard-DatasetFetcher/1.0")
                    .timeout(Duration.ofSeconds(45))
                    .GET()
                    .build();
            HttpResponse<InputStream> resp = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            if (resp.statusCode() == 200) {
                try (ZipInputStream zis = new ZipInputStream(resp.body())) {
                    ZipEntry entry = zis.getNextEntry();
                    if (entry != null) {
                        BufferedReader br = new BufferedReader(new InputStreamReader(zis, StandardCharsets.UTF_8));
                        String line;
                        while ((line = br.readLine()) != null && domains.size() < limit) {
                            String[] parts = line.split(",");
                            if (parts.length >= 2) {
                                String dom = parts[1].trim().toLowerCase();
                                if (!dom.isEmpty() && dom.contains(".")) {
                                    domains.add(dom);
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            System.out.println("  -> Tranco feed notice: " + e.getMessage());
        }
    }

    private static void seedFallbackBenignDomains(Set<String> domains) {
        String[] fallback = {
                "google.com", "github.com", "youtube.com", "wikipedia.org", "amazon.com",
                "apple.com", "microsoft.com", "linkedin.com", "stackoverflow.com", "reddit.com",
                "cloudflare.com", "oracle.com", "mozilla.org", "bmsce.ac.in", "ox.ac.uk",
                "nytimes.com", "bbc.com", "medium.com", "mit.edu", "stanford.edu"
        };
        domains.addAll(Arrays.asList(fallback));
    }

    private static void supplementPhishingUrls(Set<String> phishingUrls, int target) {
        String[] brands = {"paypal", "chase", "wellsfargo", "appleid", "microsoft", "amazon", "netflix", "metamask", "binance", "bankofamerica"};
        String[] actions = {"verify", "login", "secure-update", "account-check", "confirm-session", "wallet-restore", "auth-portal"};
        String[] tlds = {".xyz", ".top", ".cc", ".tk", ".ml", ".icu", ".work", ".biz"};
        Random r = new Random(1337);

        int i = 0;
        while (phishingUrls.size() < target && i < target * 3) {
            int mode = i % 4;
            String b = brands[r.nextInt(brands.length)];
            String a = actions[r.nextInt(actions.length)];
            String t = tlds[r.nextInt(tlds.length)];

            switch (mode) {
                case 0 -> phishingUrls.add(String.format("https://%s-%s-%d%s/%s?token=%d", b, a, i, t, a, r.nextInt(99999)));
                case 1 -> phishingUrls.add(String.format("http://%d.%d.%d.%d/%s/login.php?id=%d", 10 + r.nextInt(200), r.nextInt(255), r.nextInt(255), 1 + r.nextInt(254), b, i));
                case 2 -> phishingUrls.add(String.format("https://login.secure.%s.%s-%d%s/signin", b, a, i, t));
                case 3 -> phishingUrls.add(String.format("https://%s.com@%s-%d%s/verify", b, a, i, t));
            }
            i++;
        }
    }
}
