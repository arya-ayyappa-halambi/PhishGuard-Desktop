const params = new URLSearchParams(location.search);
const targetUrl = params.get("url") || "";
const status = params.get("status") || "PHISHING";
const confidence = params.get("confidence") || "High Phishing Confidence";
let reasons = [];
try {
  reasons = JSON.parse(params.get("reasons") || "[]");
} catch {}

document.getElementById("targetUrl").textContent = targetUrl;
document.getElementById("confidencePill").textContent = `${status} — ${confidence}`;

const list = document.getElementById("reasonsList");
if (reasons.length === 0) {
  const li = document.createElement("li");
  li.textContent = "Flagged by PhishGuard 500k-URL Machine Learning & Blacklist Engine.";
  list.appendChild(li);
} else {
  for (const r of reasons) {
    const li = document.createElement("li");
    li.textContent = r;
    list.appendChild(li);
  }
}

document.getElementById("goBackBtn").addEventListener("click", () => {
  if (history.length > 1) {
    history.back();
  } else {
    window.close();
  }
});

document.getElementById("proceedBtn").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "ALLOW_URL", url: targetUrl });
  location.href = targetUrl;
});
