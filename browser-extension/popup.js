async function initPopup() {
  const connPill = document.getElementById("connPill");
  const statusBadge = document.getElementById("statusBadge");
  const confText = document.getElementById("confText");
  const tabUrl = document.getElementById("tabUrl");
  const ticksToggle = document.getElementById("ticksToggle");
  const blockToggle = document.getElementById("blockToggle");

  const settings = await chrome.storage.local.get({ enableTicks: true, enableBlocking: true });
  ticksToggle.checked = settings.enableTicks;
  blockToggle.checked = settings.enableBlocking;

  ticksToggle.addEventListener("change", async () => {
    await chrome.storage.local.set({ enableTicks: ticksToggle.checked });
  });
  blockToggle.addEventListener("change", async () => {
    await chrome.storage.local.set({ enableBlocking: blockToggle.checked });
  });

  const health = await chrome.runtime.sendMessage({ type: "HEALTH" });
  if (!health || !health.online) {
    connPill.textContent = "Desktop Offline";
    connPill.classList.add("offline");
    statusBadge.textContent = "ENGINE OFFLINE";
    confText.textContent = "Launch PhishGuard Desktop (./run.sh) to enable live protection.";
    return;
  }

  connPill.textContent = "Java ML Active";
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url || !tab.url.startsWith("http")) {
    statusBadge.textContent = "BROWSER PAGE";
    confText.textContent = "Open any http/https website to view safety score.";
    return;
  }

  tabUrl.textContent = tab.url;
  const res = await chrome.runtime.sendMessage({ type: "SCAN_SINGLE", url: tab.url, persist: false });
  if (!res || res.offline) {
    statusBadge.textContent = "UNAVAILABLE";
    confText.textContent = "Could not inspect active URL.";
    return;
  }

  statusBadge.textContent = res.status;
  if (res.status === "SAFE") statusBadge.style.background = "#1B5E20";
  else if (res.status === "SUSPICIOUS") statusBadge.style.background = "#E65100";
  else statusBadge.style.background = "#B71C1C";

  confText.textContent = res.confidenceText;
}

initPopup();
