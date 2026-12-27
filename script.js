
let scanHistory = [];

try {
    scanHistory = JSON.parse(
        localStorage.getItem("phishguardHistory") || "[]"
    );

    if (!Array.isArray(scanHistory)) {
        scanHistory = [];
    }
} catch {
    scanHistory = [];
}

function analyzeEmail() {
    const sender = document.getElementById("sender").value.trim();
    const subject = document.getElementById("subject").value.trim();
    const message = document.getElementById("message").value.trim();

    if (!sender || !subject || !message) {
        alert("Please fill all fields.");
        return;
    }

    const emailText = (subject + " " + message).toLowerCase();

    let riskScore = 0;
    let findings = [];

    const suspiciousWords = [
        "urgent", "verify your account", "password",
        "bank details", "click here", "limited time",
        "account suspended", "claim your prize",
        "free money", "otp", "credit card"
    ];

    suspiciousWords.forEach(word => {
        if (emailText.includes(word)) {
            riskScore += 10;
            findings.push("Suspicious keyword: " + word);
        }
    });

    if (/https?:\/\/|www\./i.test(message)) {
        riskScore += 20;
        findings.push("Email contains a web link.");
    }

    if (/bit\.ly|tinyurl\.com|t\.co/i.test(message)) {
        riskScore += 20;
        findings.push("Shortened URL detected.");
    }

    if (/password|otp|bank details|credit card/i.test(message)) {
        riskScore += 15;
        findings.push("Sensitive information may be requested.");
    }

    const parts = sender.toLowerCase().split("@");
    const trustedDomains = ["gmail.com", "outlook.com", "yahoo.com"];

    if (
        parts.length !== 2 ||
        !parts[0] ||
        !parts[1].includes(".")
    ) {
        riskScore += 20;
        findings.push("Unusual sender email format.");
    } else if (!trustedDomains.includes(parts[1])) {
        riskScore += 10;
        findings.push("Sender domain needs verification.");
    }

    riskScore = Math.min(riskScore, 100);

    let category;

    if (riskScore >= 50) {
        category = "High Risk";
    } else if (riskScore >= 20) {
        category = "Suspicious";
    } else {
        category = "Safe";
    }

    if (findings.length === 0) {
        findings.push("No obvious suspicious patterns detected.");
    }

    const scan = {
        sender,
        subject,
        score: riskScore,
        category,
        findings,
        date: new Date().toLocaleString()
    };

    scanHistory.unshift(scan);
    scanHistory = scanHistory.slice(0, 100);

    saveHistory();
    showResult(scan);
    updateDashboard();
}

function showResult(scan) {
    document.getElementById("result").classList.remove("hidden");

    const status = document.getElementById("status");

    status.textContent = scan.category;
    status.style.color =
        scan.category === "High Risk" ? "#dc2626" :
        scan.category === "Suspicious" ? "#d97706" : "#16a34a";

    document.getElementById("score").textContent =
        "Risk Score: " + scan.score + "/100";

    const reasons = document.getElementById("reasons");
    reasons.innerHTML = "";

    scan.findings.forEach(reason => {
        const li = document.createElement("li");
        li.textContent = reason;
        reasons.appendChild(li);
    });
}

function saveHistory() {
    try {
        localStorage.setItem(
            "phishguardHistory",
            JSON.stringify(scanHistory)
        );
    } catch {
        alert("Browser storage is full. Some scans may not be saved.");
    }
}

function updateDashboard() {
    const total = scanHistory.length;

    const safe = scanHistory.filter(
        scan => scan.category === "Safe"
    ).length;

    const suspicious = scanHistory.filter(
        scan => scan.category === "Suspicious"
    ).length;

    const fraud = scanHistory.filter(
        scan => scan.category === "High Risk"
    ).length;

    document.getElementById("totalScanned").textContent = total;
    document.getElementById("safeCount").textContent = safe;
    document.getElementById("suspiciousCount").textContent = suspicious;
    document.getElementById("fraudCount").textContent = fraud;

    const table = document.getElementById("historyTable");
    table.innerHTML = "";

    if (total === 0) {
        table.innerHTML =
            '<tr><td colspan="5" class="empty">No emails scanned yet.</td></tr>';
    } else {
        scanHistory.slice(0, 10).forEach(scan => {
            const row = table.insertRow();

            const values = [
                scan.sender,
                scan.subject,
                scan.score + "/100"
            ];

            values.forEach(value => {
                const cell = row.insertCell();
                cell.textContent = value;
            });

            const statusCell = row.insertCell();
            const badge = document.createElement("span");

            badge.textContent = scan.category;
            badge.className = "status-label " +
                (scan.category === "Safe" ? "safe-label" :
                scan.category === "Suspicious" ? "suspicious-label" :
                "fraud-label");

            statusCell.appendChild(badge);

            const dateCell = row.insertCell();
            dateCell.textContent = scan.date || "Previously scanned";
        });
    }

    updateRiskChart(safe, suspicious, fraud, total);
}

function updateRiskChart(safe, suspicious, fraud, total) {
    const canvas = document.getElementById("riskChart");

    if (!canvas) return;

    const ctx = canvas.getContext("2d");

    const centerX = 150;
    const centerY = 150;
    const radius = 100;
    const thickness = 28;

    ctx.clearRect(0, 0, 300, 300);

    // Background ring
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, 0, Math.PI * 2);
    ctx.strokeStyle = "#edf1f7";
    ctx.lineWidth = thickness;
    ctx.stroke();

    if (total > 0) {
        const data = [
            { value: safe, color: "#16a34a" },
            { value: suspicious, color: "#f59e0b" },
            { value: fraud, color: "#dc2626" }
        ];

        let startAngle = -Math.PI / 2;

        data.forEach(item => {
            if (item.value === 0) return;

            const angle = (item.value / total) * Math.PI * 2;

            ctx.beginPath();
            ctx.arc(
                centerX,
                centerY,
                radius,
                startAngle,
                startAngle + angle
            );

            ctx.strokeStyle = item.color;
            ctx.lineWidth = thickness;
            ctx.lineCap = "butt";
            ctx.stroke();

            startAngle += angle;
        });
    }

    // Chart center
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillStyle = "#172b4d";
    ctx.font = "bold 36px Arial";
    ctx.fillText(total, centerX, centerY - 10);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "13px Arial";
    ctx.fillText("Scanned", centerX, centerY + 20);

    // Percentages
    document.getElementById("safePercent").textContent =
        total ? Math.round(safe / total * 100) + "%" : "0%";

    document.getElementById("suspiciousPercent").textContent =
        total ? Math.round(suspicious / total * 100) + "%" : "0%";

    document.getElementById("fraudPercent").textContent =
        total ? Math.round(fraud / total * 100) + "%" : "0%";
}

function clearForm() {
    document.getElementById("sender").value = "";
    document.getElementById("subject").value = "";
    document.getElementById("message").value = "";

    document.getElementById("result").classList.add("hidden");
}

function clearHistory() {
    if (!confirm("Are you sure you want to delete all scan history?")) {
        return;
    }

    scanHistory = [];
    saveHistory();

    document.getElementById("result").classList.add("hidden");

    updateDashboard();
}

// Load saved scans and draw chart on startup
updateDashboard();
