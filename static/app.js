const demo = document.getElementById("demo");
const status = document.getElementById("status");
const refreshLocal = document.getElementById("refresh-local");
const allInterfaces = document.getElementById("all-interfaces");
const summarize = document.getElementById("summarize");
const topFive = document.getElementById("top-five");
const showAllRisks = document.getElementById("show-all-risks");
const localResults = document.getElementById("local-results");
const localRows = document.getElementById("local-endpoints");
const results = document.getElementById("results");
const rows = document.getElementById("services");
const resultTitle = document.getElementById("results-title");
let lastRanking = [];

function tableRow(values) {
  const row = document.createElement("tr");
  for (const value of values) {
    row.insertCell().textContent = value;
  }
  return row;
}

function renderResults(limit = lastRanking.length) {
  rows.replaceChildren(...lastRanking.slice(0, limit).map((service) => tableRow([
    service.port + "/" + service.protocol,
    service.service,
    service.version || "Unknown",
    service.encrypted,
    service.risk,
    service.risk_score.toFixed(3),
    Math.round(service.confidence * 100) + "%",
  ])));
  const filtered = limit < lastRanking.length;
  showAllRisks.hidden = !filtered;
  resultTitle.textContent = filtered ? "Top five risks" : "Ranked services";
  localResults.hidden = true;
  results.hidden = false;
}

function setInventoryBusy(busy) {
  analyzingInventory = busy;
  for (const button of [demo, refreshLocal, allInterfaces, summarize, topFive, showAllRisks]) {
    button.disabled = busy;
  }
  updateInventoryControls();
}

async function runAnalysis(records) {
  setInventoryBusy(true);
  status.textContent = "Analyzing inventory…";

  try {
    const json = records ? JSON.stringify(records) : null;
    if (json && new TextEncoder().encode(json).byteLength > maxInventoryBytes) {
      throw new Error("The edited inventory exceeds 256 KB. Remove some rows and retry.");
    }
    const response = json
      ? await fetch(inventoryForm.dataset.riskUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: json,
        })
      : await fetch(inventoryForm.dataset.demoUrl);
    if (response.status >= 500) {
      throw new Error("The risk model is unavailable. Check the local server.");
    }
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error);

    lastRanking = payload.services;
    renderResults();
    status.textContent = (records ? "Service inventory" : "Sample inventory") +
      " · " + lastRanking.length + " ranked";
  } catch (error) {
    status.textContent = error instanceof TypeError
      ? "Could not reach the local server."
      : error.message;
  } finally {
    setInventoryBusy(false);
  }
}

inventoryForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!analyze.disabled) runAnalysis(readInventoryPreview());
});

demo.addEventListener("click", () => runAnalysis());

function hasRanking() {
  if (lastRanking.length > 0) return true;
  status.textContent = "Analyze a service inventory or try the sample first.";
  return false;
}

summarize.addEventListener("click", () => {
  if (!hasRanking()) return;
  const totals = { high: 0, medium: 0, low: 0 };
  for (const service of lastRanking) totals[service.risk]++;
  renderResults();
  status.textContent = "Last analysis · " + lastRanking.length + " services · " +
    totals.high + " high, " + totals.medium + " medium, " + totals.low + " low risk.";
});

topFive.addEventListener("click", () => {
  if (!hasRanking()) return;
  renderResults(5);
  status.textContent = "Showing " + Math.min(5, lastRanking.length) +
    " of " + lastRanking.length + " ranked services.";
});

showAllRisks.addEventListener("click", () => {
  renderResults();
  resultTitle.focus();
  status.textContent = "Showing all " + lastRanking.length + " ranked services.";
});

async function loadLocalInventory(wildcardOnly) {
  setInventoryBusy(true);
  status.textContent = "Reading local sockets…";
  try {
    const response = await fetch(inventoryForm.dataset.localUrl);
    if (response.status === 403) {
      status.textContent = "Open the dashboard on the computer running VoiceSOC.";
      return;
    }
    const payload = await response.json();
    if (!response.ok) {
      status.textContent = payload.error;
      return;
    }
    const endpoints = wildcardOnly
      ? payload.endpoints.filter((endpoint) => endpoint.binding === "All interfaces")
      : payload.endpoints;
    localRows.replaceChildren(...endpoints.map((endpoint) =>
      tableRow([endpoint.address, endpoint.port, endpoint.protocol, endpoint.binding])));
    results.hidden = true;
    localResults.hidden = endpoints.length === 0;
    const title = wildcardOnly ? "All-interface local bindings" : "Local inventory";
    status.textContent = endpoints.length
      ? title + " · " + endpoints.length + " sockets"
      : wildcardOnly
        ? "No sockets bound to all interfaces were visible."
        : "No local listeners or unconnected UDP sockets were visible.";
  } catch {
    status.textContent = "Could not read the local socket inventory.";
  } finally {
    setInventoryBusy(false);
  }
}

refreshLocal.addEventListener("click", () => loadLocalInventory(false));
allInterfaces.addEventListener("click", () => loadLocalInventory(true));
