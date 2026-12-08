const form = document.getElementById("inventory-form");
const inventory = document.getElementById("inventory");
const analyze = document.getElementById("analyze");
const demo = document.getElementById("demo");
const status = document.getElementById("status");
const refreshLocal = document.getElementById("refresh-local");
const localResults = document.getElementById("local-results");
const localRows = document.getElementById("local-endpoints");
const results = document.getElementById("results");
const rows = document.getElementById("services");

function renderResults(services) {
  rows.replaceChildren(...services.map((service) => {
    const row = document.createElement("tr");
    const cells = [
      service.port + "/" + service.protocol,
      service.service,
      service.version || "Unknown",
      service.encrypted,
      service.risk,
      service.risk_score.toFixed(3),
      Math.round(service.confidence * 100) + "%",
    ];
    for (const value of cells) {
      row.insertCell().textContent = value;
    }
    return row;
  }));
  results.hidden = false;
}

function setInventoryBusy(busy) {
  analyze.disabled = busy;
  demo.disabled = busy;
  refreshLocal.disabled = busy;
}

function hideInventoryResults() {
  results.hidden = true;
  localResults.hidden = true;
}

async function runAnalysis(file) {
  setInventoryBusy(true);
  hideInventoryResults();
  status.textContent = "Analyzing inventory…";

  try {
    if (file && file.size > 256 * 1024) {
      status.textContent = "The inventory exceeds 256 KB.";
      return;
    }

    const response = file
      ? await fetch(form.dataset.riskUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: await file.text(),
        })
      : await fetch(form.dataset.demoUrl);
    if (response.status >= 500) {
      throw new Error("The risk model is unavailable. Check the local server.");
    }
    const payload = await response.json();
    if (!response.ok) {
      status.textContent = payload.error;
      return;
    }

    renderResults(payload.services);
    status.textContent = (file ? "Uploaded inventory" : "Sample inventory") +
      " · " + payload.services.length + " ranked";
  } catch (error) {
    status.textContent = error instanceof TypeError
      ? "Could not reach the local server."
      : error.message;
  } finally {
    setInventoryBusy(false);
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (inventory.files.length) {
    runAnalysis(inventory.files[0]);
  }
});

demo.addEventListener("click", () => runAnalysis());

refreshLocal.addEventListener("click", async () => {
  setInventoryBusy(true);
  hideInventoryResults();
  status.textContent = "Reading local sockets…";
  try {
    const response = await fetch(form.dataset.localUrl);
    if (response.status === 403) {
      status.textContent = "Open the dashboard on the computer running VoiceSOC.";
      return;
    }
    const payload = await response.json();
    if (!response.ok) {
      status.textContent = payload.error;
      return;
    }
    localRows.replaceChildren(...payload.endpoints.map((endpoint) => {
      const row = document.createElement("tr");
      for (const value of [endpoint.address, endpoint.port, endpoint.protocol, endpoint.binding]) {
        row.insertCell().textContent = value;
      }
      return row;
    }));
    localResults.hidden = payload.endpoints.length === 0;
    status.textContent = payload.endpoints.length
      ? "Local inventory · " + payload.endpoints.length + " sockets"
      : "No local listeners or unconnected UDP sockets were visible.";
  } catch {
    status.textContent = "Could not read the local socket inventory.";
  } finally {
    setInventoryBusy(false);
  }
});
