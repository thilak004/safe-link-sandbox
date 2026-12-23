function analyzeURL() {
    const input = document.getElementById("url").value.trim();
    const result = document.getElementById("result");

    if (input === "") {
        result.innerHTML = "Please enter a website URL.";
        return;
    }

    let url;

    try {
        url = new URL(input);
    } catch (error) {
        result.innerHTML = "Invalid URL. Please enter a valid website link.";
        return;
    }

    const hostname = url.hostname.toLowerCase();
    let warnings = [];

    if (url.protocol !== "https:") {
        warnings.push("Website does not use HTTPS.");
    }

    if (hostname.includes("@")) {
        warnings.push("URL contains a suspicious character.");
    }

    if (hostname.includes("-")) {
        warnings.push("Domain contains hyphens.");
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
        warnings.push("Website uses an IP address instead of a domain.");
    }

    if (hostname.length > 40) {
        warnings.push("Unusually long domain name.");
    }

    if (warnings.length > 0) {
        result.innerHTML =
            "<h3>Potentially Suspicious</h3><ul>" +
            warnings.map(item => `<li>${item}</li>`).join("") +
            "</ul><p>Further verification is recommended.</p>";
    } else {
        result.innerHTML =
            "<h3>No Basic Warning Detected</h3>" +
            "<p>This URL passed basic checks. It is not guaranteed to be safe.</p>";
    }
}