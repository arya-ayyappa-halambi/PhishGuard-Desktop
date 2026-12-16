(() => {
  const MARKER_ATTR = "data-phishguard-checked";
  const resultCache = new Map();
  let scanScheduled = false;

  function createTickBadge(res) {
    const badge = document.createElement("span");
    badge.className = "phishguard-inline-tick";
    badge.style.cssText = [
      "display:inline-flex",
      "align-items:center",
      "justify-content:center",
      "vertical-align:middle",
      "margin-left:6px",
      "margin-right:2px",
      "width:16px",
      "height:16px",
      "border-radius:50%",
      "cursor:help",
      "flex-shrink:0",
      "box-shadow:0 1px 3px rgba(0,0,0,0.22)"
    ].join(";");

    let bg = "#1B5E20";
    let svgPath = '<path d="M4.5 8.5l2.3 2.3L11.5 5.5" stroke="#fff" stroke-width="2" fill="none" stroke-linecap="round" stroke-linejoin="round"/>';
    if (res.status === "SUSPICIOUS") {
      bg = "#E65100";
      svgPath = '<path d="M8 4v4.5M8 11.2v.8" stroke="#fff" stroke-width="2" stroke-linecap="round"/>';
    } else if (res.status === "PHISHING") {
      bg = "#B71C1C";
      svgPath = '<path d="M5 5l6 6M11 5l-6 6" stroke="#fff" stroke-width="2" stroke-linecap="round"/>';
    }

    badge.style.backgroundColor = bg;
    badge.innerHTML = `<svg width="14" height="14" viewBox="0 0 16 16" xmlns="http://www.w3.org/2000/svg">${svgPath}</svg>`;

    const reasonsText = (res.reasons && res.reasons.length > 0) ? "\n• " + res.reasons.join("\n• ") : "";
    badge.title = `PhishGuard: ${res.status}\n${res.confidenceText}${reasonsText}`;
    return badge;
  }

  function isCandidateLink(a) {
    if (!a || !a.href) return false;
    if (a.hasAttribute(MARKER_ATTR)) return false;
    if (!a.href.startsWith("http://") && !a.href.startsWith("https://")) return false;
    // Skip empty/icon-only links unless they are search headings
    const text = (a.innerText || "").trim();
    if (!text && !a.querySelector("h3")) return false;
    // Skip internal Google navigation links on search pages
    if (location.hostname.includes("google.") && a.href.includes("google.com/search")) return false;
    return true;
  }

  function attachBadgeToLink(a, res) {
    if (a.hasAttribute(MARKER_ATTR)) return;
    a.setAttribute(MARKER_ATTR, res.status);

    const badge = createTickBadge(res);
    const heading = a.querySelector("h3");
    if (heading) {
      heading.appendChild(badge);
    } else {
      a.insertAdjacentElement("afterend", badge);
    }

    if (res.status === "PHISHING" || res.status === "SUSPICIOUS") {
      a.addEventListener("click", (e) => {
        if (res.status === "PHISHING") {
          e.preventDefault();
          e.stopPropagation();
          chrome.runtime.sendMessage({
            type: "SCAN_SINGLE",
            url: a.href,
            persist: true
          });
          chrome.runtime.sendMessage({
            type: "OPEN_WARNING",
            url: a.href,
            status: res.status,
            confidence: res.confidenceText,
            reasons: res.reasons || []
          });
        }
      }, true);
    }
  }

  async function scanVisibleLinks() {
    scanScheduled = false;
    const anchors = Array.from(document.querySelectorAll("a[href]")).filter(isCandidateLink);
    if (anchors.length === 0) return;

    const toScan = [];
    const seen = new Set();

    for (const a of anchors) {
      if (resultCache.has(a.href)) {
        attachBadgeToLink(a, resultCache.get(a.href));
      } else if (!seen.has(a.href) && toScan.length < 50) {
        seen.add(a.href);
        toScan.push(a.href);
      }
    }

    if (toScan.length === 0) return;

    const response = await chrome.runtime.sendMessage({ type: "SCAN_BATCH", urls: toScan });
    if (!response || response.disabled || response.offline || !Array.isArray(response.results)) {
      return;
    }

    for (const res of response.results) {
      resultCache.set(res.url, res);
    }

    for (const a of anchors) {
      if (resultCache.has(a.href)) {
        attachBadgeToLink(a, resultCache.get(a.href));
      }
    }
  }

  function scheduleScan() {
    if (scanScheduled) return;
    scanScheduled = true;
    setTimeout(scanVisibleLinks, 350);
  }

  scanVisibleLinks();
  const observer = new MutationObserver(scheduleScan);
  observer.observe(document.body, { childList: true, subtree: true });
})();
