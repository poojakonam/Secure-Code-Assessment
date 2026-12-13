
const express = require("express");
const path = require("path");

const app = express();
const PORT = 3000;

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

const rules = [
    {
        id: "SQL001",
        title: "Possible SQL Injection",
        pattern: /query\s*\([^)]*\+|SELECT\s+.+FROM\s+.+\+/i,
        severity: "High",
        message: "Possible SQL query constructed using string concatenation."
    },
    {
        id: "AUTH001",
        title: "Hardcoded Password",
        pattern: /(password|passwd|secret)\s*=\s*["'][^"']+["']/i,
        severity: "High",
        message: "A password or secret appears to be hardcoded."
    },
    {
        id: "AUTH002",
        title: "Weak Password Hashing",
        pattern: /md5\s*\(|sha1\s*\(/i,
        severity: "Medium",
        message: "MD5 or SHA1 may be unsuitable for password storage."
    },
    {
        id: "JS001",
        title: "Use of eval()",
        pattern: /\beval\s*\(/,
        severity: "High",
        message: "eval() can execute dynamically supplied code."
    },
    {
        id: "JS002",
        title: "Potentially Unsafe HTML",
        pattern: /\.innerHTML\s*=/,
        severity: "Medium",
        message: "Assigning untrusted content to innerHTML may cause XSS."
    },
    {
        id: "DEBUG001",
        title: "Debug Logging",
        pattern: /console\.log\s*\(/,
        severity: "Low",
        message: "Debug logging may expose information in production."
    }
];

app.post("/api/scan", (req, res) => {
    const { code } = req.body;

    if (typeof code !== "string" || !code.trim()) {
        return res.status(400).json({
            error: "Please enter source code to scan."
        });
    }

    if (code.length > 100000) {
        return res.status(413).json({
            error: "Code size must be below 100 KB."
        });
    }

    const findings = [];

    code.split("\n").forEach((line, index) => {
        rules.forEach(rule => {
            if (rule.pattern.test(line)) {
                findings.push({
                    id: rule.id,
                    title: rule.title,
                    severity: rule.severity,
                    message: rule.message,
                    line: index + 1,
                    snippet: line.trim().slice(0, 160)
                });
            }
        });
    });

    const summary = {
        total: findings.length,
        high: findings.filter(f => f.severity === "High").length,
        medium: findings.filter(f => f.severity === "Medium").length,
        low: findings.filter(f => f.severity === "Low").length
    };

    res.json({
        success: true,
        summary,
        findings,
        scannedAt: new Date().toISOString(),
        note: "This is a basic pattern-based scanner, not a complete security audit."
    });
});

app.listen(PORT, () => {
    console.log(`Secure Code Assessment running at http://localhost:${PORT}`);
});
