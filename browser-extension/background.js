const API_BASE = "http://127.0.0.1:8765";
const allowedForSession = new Set();

async function getSettings() {
  const data = await chrome.storage.local.get({
    enableTicks: true,
    enableBlocking: true
  });
  return data;
}

async function scanSingleUrl(url, persist = false) {
  try {
    const resp = await fetch(`${API_BASE}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, persist })
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

async function scanBatchUrls(urls) {
  try {
    const resp = await fetch(`${API_BASE}/api/scan-batch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls })
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

async function checkHealth() {
  try {
    const resp = await fetch(`${API_BASE}/api/health`);
    return resp.ok;
  } catch {
    return false;
  }
}

async function updateTabBadge(tabId, status) {
  if (!status) {
    await chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }
  if (status === "SAFE") {
    await chrome.action.setBadgeText({ tabId, text: "OK" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#1B5E20" });
  } else if (status === "SUSPICIOUS") {
    await chrome.action.setBadgeText({ tabId, text: "!" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#E65100" });
  } else if (status === "PHISHING") {
    await chrome.action.setBadgeText({ tabId, text: "X" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#B71C1C" });
  }
}

// Intercept top-level navigation to dangerous PHISHING URLs before they load
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) return;
  if (url.startsWith(API_BASE) || allowedForSession.has(url)) return;

  const settings = await getSettings();
  if (!settings.enableBlocking) return;

  const res = await scanSingleUrl(url, false);
  if (!res) return;

  await updateTabBadge(details.tabId, res.status);

  if (res.status === "PHISHING") {
    // Log blocked click in PhishGuard Desktop Audit Log
    await scanSingleUrl(url, true);
    const warningUrl = chrome.runtime.getURL("warning.html") +
      "?url=" + encodeURIComponent(url) +
      "&status=" + encodeURIComponent(res.status) +
      "&confidence=" + encodeURIComponent(res.confidenceText) +
      "&reasons=" + encodeURIComponent(JSON.stringify(res.reasons || []));
    await chrome.tabs.update(details.tabId, { url: warningUrl });
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url && tab.url.startsWith("http")) {
    const res = await scanSingleUrl(tab.url, false);
    if (res) {
      await updateTabBadge(tabId, res.status);
    }
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (msg.type === "SCAN_BATCH") {
      const settings = await getSettings();
      if (!settings.enableTicks) {
        sendResponse({ disabled: true, results: [] });
        return;
      }
      const data = await scanBatchUrls(msg.urls || []);
      sendResponse(data || { offline: true, results: [] });
    } else if (msg.type === "SCAN_SINGLE") {
      const res = await scanSingleUrl(msg.url, Boolean(msg.persist));
      sendResponse(res || { offline: true });
    } else if (msg.type === "ALLOW_URL") {
      if (msg.url) allowedForSession.add(msg.url);
      sendResponse({ ok: true });
    } else if (msg.type === "HEALTH") {
      const online = await checkHealth();
      sendResponse({ online });
    } else if (msg.type === "OPEN_WARNING") {
      const warningUrl = chrome.runtime.getURL("warning.html") +
        "?url=" + encodeURIComponent(msg.url) +
        "&status=" + encodeURIComponent(msg.status) +
        "&confidence=" + encodeURIComponent(msg.confidence) +
        "&reasons=" + encodeURIComponent(JSON.stringify(msg.reasons || []));
      if (sender.tab && sender.tab.id) {
        await chrome.tabs.update(sender.tab.id, { url: warningUrl });
      }
      sendResponse({ ok: true });
    }
  })();
  return true;
});
