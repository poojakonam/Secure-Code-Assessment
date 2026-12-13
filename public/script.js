
const codeInput = document.getElementById("codeInput");
const scanBtn = document.getElementById("scanBtn");
const sampleBtn = document.getElementById("sampleBtn");
const clearBtn = document.getElementById("clearBtn");
const message = document.getElementById("message");
const results = document.getElementById("results");
const findingsContainer = document.getElementById("findings");
const severityFilter = document.getElementById("severityFilter");
const downloadBtn = document.getElementById("downloadBtn");

let latestReport = null;

sampleBtn.addEventListener("click", () => {
    codeInput.value = `const password = "admin123";

function login(user) {
  const query = "SELECT * FROM users WHERE name = '" + user + "'";
  eval("console.log(user)");
  document.getElementById("output").innerHTML = user;
  console.log("Login attempt");
  return query;
}

const hash = md5(password);`;

    message.textContent = "Sample code loaded. Click Scan Code.";
    message.style.color = "#14805e";
});

clearBtn.addEventListener("click", () => {
    codeInput.value = "";
    message.textContent = "";
    results.classList.add("hidden");
    latestReport = null;
});

scanBtn.addEventListener("click", async () => {
    const code = codeInput.value.trim();

    if (!code) {
        message.textContent = "Please enter source code first.";
        message.style.color = "#dc3545";
        return;
    }

    scanBtn.disabled = true;
    scanBtn.textContent = "Scanning...";
    message.textContent = "Analyzing source code...";

    try {
        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ code })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Scan failed.");
        }

        latestReport = data;
        displayResults(data);

        message.textContent = "Security scan completed successfully.";
        message.style.color = "#14805e";
    } catch (error) {
        message.textContent = error.message;
        message.style.color = "#dc3545";
    } finally {
        scanBtn.disabled = false;
        scanBtn.textContent = "🔍 Scan Code";
    }
});

function displayResults(data) {
    document.getElementById("totalCount").textContent =
        data.summary.total;

    document.getElementById("highCount").textContent =
        data.summary.high;

    document.getElementById("mediumCount").textContent =
        data.summary.medium;

    document.getElementById("lowCount").textContent =
        data.summary.low;

    severityFilter.value = "all";
    renderFindings(data.findings);

    results.classList.remove("hidden");
    results.scrollIntoView({ behavior: "smooth" });
}

function renderFindings(findings) {
    findingsContainer.innerHTML = "";

    const filter = severityFilter.value;

    const filtered = findings.filter(item =>
        filter === "all" || item.severity === filter
    );

    if (filtered.length === 0) {
        findingsContainer.textContent = "No matching security issues found.";
        return;
    }

    filtered.forEach(item => {
        const card = document.createElement("div");
        card.className = `finding ${item.severity}`;

        const heading = document.createElement("h3");
        heading.textContent = item.title;

        const badge = document.createElement("span");
        badge.className = "severity";
        badge.textContent = item.severity;

        const description = document.createElement("p");
        description.textContent = item.message;

        const line = document.createElement("p");
        line.textContent = `Line: ${item.line} | Rule: ${item.id}`;

        const snippet = document.createElement("p");
        snippet.textContent = `Code: ${item.snippet}`;

        heading.appendChild(badge);
        card.append(heading, description, line, snippet);
        findingsContainer.appendChild(card);
    });
}

severityFilter.addEventListener("change", () => {
    if (latestReport) {
        renderFindings(latestReport.findings);
    }
});

downloadBtn.addEventListener("click", () => {
    if (!latestReport) return;

    const report = [
        "SECURE CODE ASSESSMENT REPORT",
        "================================",
        `Scan Date: ${latestReport.scannedAt}`,
        `Total Issues: ${latestReport.summary.total}`,
        `High Risk: ${latestReport.summary.high}`,
        `Medium Risk: ${latestReport.summary.medium}`,
        `Low Risk: ${latestReport.summary.low}`,
        "",
        "SECURITY FINDINGS",
        "================================",
        ...latestReport.findings.map(item =>
            `Rule: ${item.id}\nTitle: ${item.title}\nSeverity: ${item.severity}\nLine: ${item.line}\nDescription: ${item.message}\nCode: ${item.snippet}\n`
        ),
        "",
        latestReport.note
    ].join("\n");

    const blob = new Blob([report], {
        type: "text/plain"
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "security-assessment-report.txt";
    link.click();

    URL.revokeObjectURL(url);
});
