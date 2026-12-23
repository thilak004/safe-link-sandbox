document.getElementById("analyzeBtn").addEventListener("click", async function () {
    const url = document.getElementById("urlInput").value.trim();
    const result = document.getElementById("result");

    if (!url) {
        result.innerText = "Please enter a website URL.";
        return;
    }

    result.innerText = "Analyzing URL...";

    try {
        const response = await fetch("/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url: url })
        });

        const data = await response.json();
        result.innerText = data.message || "Analysis completed.";

    } catch (error) {
        result.innerText = "Error connecting to Python server.";
        console.error(error);
    }
});