// VoiceSOC dashboard. Sends the command to /api/command and shows the result.
// All text from the scan is added with textContent, never as HTML, so it is safe.

const $ = (id) => document.getElementById(id);
const input = $("command");
const runBtn = $("run");
const micBtn = $("mic");
const statusEl = $("status");

// Scan history for this browser session. Phase 7 adds saved history on the server.
const history = [];

function setStatus(message, isError = false) {
  statusEl.textContent = message;
  statusEl.classList.toggle("error", isError);
}

// Make a table cell with plain text.
function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  return td;
}

function renderTable(rows) {
  const body = $("results-body");
  body.replaceChildren();
  $("table-empty").hidden = rows.length > 0;
  $("results-body").closest(".table-wrap").hidden = rows.length === 0;

  rows.forEach((row, i) => {
    const tr = document.createElement("tr");
    tr.className = "risk-" + row.risk;
    tr.append(cell(i + 1), cell(row.port + "/" + row.protocol, "port"), cell(row.service),
              cell(row.version || "unknown"), cell(row.encrypted));

    const riskCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "badge " + row.risk;
    badge.textContent = row.risk;
    riskCell.append(badge);
    tr.append(riskCell, cell(Math.round(row.confidence * 100) + "%"));
    body.append(tr);
  });
}

function render(data) {
  $("placeholder").hidden = true;
  $("summary-card").hidden = false;
  $("table-card").hidden = false;
  $("summary-1").textContent = data.summary[0] || "";
  $("summary-2").textContent = data.summary[1] || "";
  $("scan-time").textContent =
    data.scan_time_seconds == null ? "" : "Scan to report: " + data.scan_time_seconds + " s";
  renderTable(data.table || []);
}

function renderHistory() {
  const list = $("history-list");
  list.replaceChildren();
  $("history-empty").hidden = history.length > 0;

  // Newest first
  history.slice().reverse().forEach((entry) => {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    const when = document.createElement("span");
    when.className = "when";
    when.textContent = entry.time;
    const what = document.createElement("span");
    what.className = "what";
    what.textContent = entry.data.target + ": " + entry.data.table.length + " open ports";
    btn.append(when, what);
    btn.addEventListener("click", () => render(entry.data));
    li.append(btn);
    list.append(li);
  });
}

async function runCommand() {
  const text = input.value.trim();
  if (!text) {
    setStatus("Type or speak a command first.", true);
    return;
  }

  runBtn.disabled = true;
  setStatus("Working on it...");
  try {
    const res = await fetch("/api/command", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    const data = await res.json();
    if (!res.ok) {
      setStatus(data.error || "Something went wrong.", true);
      return;
    }
    render(data);
    setStatus("");
    if (data.intent === "scan") {
      history.push({ time: new Date().toLocaleTimeString(), data });
      renderHistory();
    }
  } catch (err) {
    setStatus("Could not reach the server. Is app.py running?", true);
  } finally {
    runBtn.disabled = false;
  }
}

runBtn.addEventListener("click", runCommand);
input.addEventListener("keydown", (e) => {
  if (e.key === "Enter") runCommand();
});

// Optional mic button using the browser Web Speech API. Hidden if not supported.
const Recognition = window.SpeechRecognition || window.webkitSpeechRecognition;
if (Recognition) {
  micBtn.hidden = false;
  const recognizer = new Recognition();
  recognizer.lang = "en-US";
  recognizer.onresult = (e) => {
    input.value = e.results[0][0].transcript;
    runCommand();
  };
  recognizer.onend = () => micBtn.classList.remove("listening");
  recognizer.onerror = () => setStatus("The microphone did not work. Type your command instead.", true);
  micBtn.addEventListener("click", () => {
    micBtn.classList.add("listening");
    recognizer.start();
  });
}

renderHistory();
