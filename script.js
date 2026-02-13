let latestResult = null;

async function analyzeText() {
    const text = document.getElementById("inputText").value;

    if (!text.trim()) {
        alert("Please enter text.");
        return;
    }

    const response = await fetch("http://localhost:8000/detect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: text })
    });

    const data = await response.json();
    latestResult = data;

    displayResult(data);

    document.getElementById("downloadBtn").classList.remove("hidden");
}

function displayResult(data) {
    document.getElementById("result").classList.remove("hidden");

    const score = data.final_score;
    document.getElementById("scoreValue").innerText = `Risk Score: ${score}%`;
    document.getElementById("classification").innerText = data.classification;

    const progressBar = document.getElementById("progressBar");
    progressBar.style.width = score + "%";

    if (score >= 70) {
        progressBar.style.background = "#ff4d4d";
    } else if (score >= 40) {
        progressBar.style.background = "#ffa500";
    } else {
        progressBar.style.background = "#28a745";
    }

    // Engine Scores
    const engineDiv = document.getElementById("engineScores");
    engineDiv.innerHTML = "";
    for (const [engine, value] of Object.entries(data.engine_scores)) {
        engineDiv.innerHTML += `<div><strong>${engine}:</strong> ${value}</div>`;
    }

    // Escalations
    const escalationList = document.getElementById("escalations");
    escalationList.innerHTML = "";
    data.escalation_details.forEach(item => {
        escalationList.innerHTML += `<li>${item}</li>`;
    });

    // Categories
    const categoriesDiv = document.getElementById("categories");
    categoriesDiv.innerHTML = "";
    for (const [cat, info] of Object.entries(data.category_breakdown)) {
        if (info.capped > 0) {
            categoriesDiv.innerHTML += `
                <div>
                    <strong>${cat}</strong> → 
                    Matches: ${info.matches}, 
                    Score: ${info.score}
                </div>
            `;
        }
    }
}

function downloadPDF() {
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF();

    doc.setFontSize(18);
    doc.text("AI Scam Analysis Report", 20, 20);

    doc.setFontSize(12);
    doc.text(`Risk Score: ${latestResult.final_score}%`, 20, 35);
    doc.text(`Classification: ${latestResult.classification}`, 20, 45);

    let y = 60;
    doc.text("Engine Contributions:", 20, y);
    y += 10;

    for (const [engine, value] of Object.entries(latestResult.engine_scores)) {
        doc.text(`${engine}: ${value}`, 25, y);
        y += 8;
    }

    y += 5;
    doc.text("Escalations:", 20, y);
    y += 10;

    latestResult.escalation_details.forEach(item => {
        doc.text(item, 25, y);
        y += 8;
    });

    y += 5;
    doc.text("Triggered Categories:", 20, y);
    y += 10;

    for (const [cat, info] of Object.entries(latestResult.category_breakdown)) {
        if (info.capped > 0) {
            doc.text(`${cat} → Matches: ${info.matches}, Score: ${info.score}`, 25, y);
            y += 8;
        }
    }

    doc.save("Scam_Analysis_Report.pdf");
}
