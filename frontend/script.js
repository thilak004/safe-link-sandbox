// Safe Link Analyzer - Connected to FastAPI backend
// Important safety rules:
// 1. Always insert user input with textContent (never innerHTML).
// 2. Never render the analyzed URL as a clickable link.
// 3. If a check fails or times out, show "Unable to verify" (never Safe).

const VERDICT_CONFIG = {
    safe: {
        label: "No known threats found",
        icon: "\u2705", // check mark
        className: "verdict-safe"
    },
    suspicious: {
        label: "Suspicious",
        icon: "\u26A0\uFE0F", // warning triangle
        className: "verdict-suspicious"
    },
    dangerous: {
        label: "Dangerous",
        icon: "\u26D4", // no entry
        className: "verdict-dangerous"
    },
    unable_to_verify: {
        label: "Unable to verify",
        icon: "\u2753", // question mark
        className: "verdict-unknown"
    }
};

const analyzeForm = document.getElementById("analyzeForm");
const urlInput = document.getElementById("urlInput");
const analyzeBtn = document.getElementById("analyzeBtn");
const inputError = document.getElementById("inputError");
const loadingState = document.getElementById("loadingState");
const resultCard = document.getElementById("resultCard");
const verdictIcon = document.getElementById("verdictIcon");
const verdictText = document.getElementById("verdictText");
const resultUrl = document.getElementById("resultUrl");
const resultTime = document.getElementById("resultTime");
const resultReasons = document.getElementById("resultReasons");
const resultDisclaimer = document.getElementById("resultDisclaimer");
const modeBanner = document.getElementById("modeBanner");
const emptyHistory = document.getElementById("emptyHistory");
const historyList = document.getElementById("historyList");
const exampleButtons = document.querySelectorAll(".chip");

function showError(message) {
    inputError.textContent = message;
    inputError.hidden = false;
}

function clearError() {
    inputError.textContent = "";
    inputError.hidden = true;
}

function setLoading(isLoading) {
    loadingState.hidden = !isLoading;
    analyzeBtn.disabled = isLoading;
    analyzeBtn.textContent = isLoading ? "Analyzing..." : "Analyze";
    if (isLoading) {
        resultCard.hidden = true;
    }
}

function formatTimestamp(isoString) {
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) {
        return isoString;
    }
    return parsed.toLocaleString();
}

function renderResult(data) {
    const config = VERDICT_CONFIG[data.verdict] || VERDICT_CONFIG.unable_to_verify;

    // Reset verdict styling classes
    resultCard.classList.remove(
        "verdict-safe",
        "verdict-suspicious",
        "verdict-dangerous",
        "verdict-unknown"
    );
    resultCard.classList.add(config.className);

    // Populate fields safely using textContent
    verdictIcon.textContent = config.icon;
    verdictText.textContent = config.label;
    resultUrl.textContent = data.url;
    resultTime.textContent = formatTimestamp(data.scanned_at);

    // Clear and rebuild reasons list safely with createElement + textContent
    resultReasons.replaceChildren();
    for (const reason of data.reasons) {
        const item = document.createElement("li");
        item.textContent = reason;
        resultReasons.appendChild(item);
    }

    // Update top banner and card disclaimer honestly based on simulated vs live mode
    if (modeBanner) {
        modeBanner.textContent = data.simulated
            ? "\u26A0\uFE0F Simulated results — DEMO_MODE is enabled (mock data only). No tool can guarantee full protection."
            : "\uD83D\uDD0E Live VirusTotal API v3 check — No tool can guarantee full protection.";
    }
    if (resultDisclaimer) {
        resultDisclaimer.textContent = data.simulated
            ? "Note: These indicators are simulated for this UI preview and cannot guarantee complete protection."
            : "Note: Live scan results provide indicators only and cannot guarantee complete protection.";
    }

    resultCard.hidden = false;
}

function renderHistory(items) {
    historyList.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {
        historyList.hidden = true;
        emptyHistory.textContent = "No scan history yet. Analyzed links will appear here.";
        emptyHistory.hidden = false;
        return;
    }

    emptyHistory.hidden = true;
    historyList.hidden = false;

    for (const item of items) {
        const config = VERDICT_CONFIG[item.verdict] || VERDICT_CONFIG.unable_to_verify;

        const li = document.createElement("li");
        li.className = "history-item";

        const topRow = document.createElement("div");
        topRow.className = "history-top";

        const badge = document.createElement("span");
        badge.className = `history-badge ${config.className}`;
        badge.textContent = `${config.icon} ${config.label}`;

        const time = document.createElement("span");
        time.className = "history-time";
        time.textContent = formatTimestamp(item.scanned_at);

        topRow.appendChild(badge);
        topRow.appendChild(time);

        // Plain text only, never a clickable link
        const urlEl = document.createElement("code");
        urlEl.className = "history-url";
        urlEl.textContent = item.url;

        li.appendChild(topRow);
        li.appendChild(urlEl);
        historyList.appendChild(li);
    }
}

async function loadHistory() {
    try {
        const response = await fetch("/api/history");
        if (!response.ok) {
            throw new Error("Failed to load history");
        }
        const items = await response.json();
        renderHistory(items);
    } catch {
        historyList.hidden = true;
        emptyHistory.textContent = "Unable to load scan history right now.";
        emptyHistory.hidden = false;
    }
}

async function runScan(rawInput) {
    clearError();
    const url = rawInput.trim();

    if (!url) {
        resultCard.hidden = true;
        showError("Please enter a website URL.");
        return;
    }

    setLoading(true);

    try {
        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok) {
            setLoading(false);
            showError(data.detail || "Invalid URL. Please check and try again.");
            return;
        }

        setLoading(false);
        renderResult(data);
        loadHistory();
    } catch {
        setLoading(false);
        // Never fall back to Safe when a check fails or cannot reach the server
        renderResult({
            url,
            verdict: "unable_to_verify",
            reasons: [
                "Could not reach the analysis server.",
                "Because the check failed, this link is marked Unable to verify."
            ],
            simulated: true,
            scanned_at: new Date().toISOString()
        });
    }
}

analyzeForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runScan(urlInput.value);
});

for (const button of exampleButtons) {
    button.addEventListener("click", () => {
        const exampleUrl = button.dataset.url || "";
        urlInput.value = exampleUrl;
        runScan(exampleUrl);
    });
}

// Load latest 20 scans when the page opens
loadHistory();
