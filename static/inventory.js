const inventoryForm = document.getElementById("inventory-form");
const inventoryFile = document.getElementById("inventory");
const inventoryPreview = document.getElementById("inventory-preview");
const inventoryRows = document.getElementById("inventory-rows");
const inventoryStatus = document.getElementById("inventory-status");
const addService = document.getElementById("add-service");
const analyze = document.getElementById("analyze");
const maxServices = 1000;
const maxInventoryBytes = 256 * 1024;
const columns = [
  { name: "port", label: "Port", inputMode: "numeric", pattern: "[0-9]{1,5}" },
  { name: "protocol", label: "Protocol", list: "protocol-values", pattern: "tcp|udp" },
  { name: "service", label: "Service", limit: 64 },
  { name: "version", label: "Version", limit: 120 },
  { name: "encrypted", label: "Encryption", list: "encryption-values", pattern: "yes|no|unknown" },
];
let importingInventory = false;
let analyzingInventory = false;

function updateInventoryControls() {
  const count = inventoryRows.rows.length;
  inventoryPreview.hidden = count === 0;
  addService.disabled = importingInventory || count >= maxServices;
  analyze.disabled = importingInventory || analyzingInventory || count === 0;
  for (const [index, row] of Array.from(inventoryRows.rows).entries()) {
    for (const { name, label } of columns) {
      row.querySelector('[name="' + name + '"]').setAttribute("aria-label", label + " for row " + (index + 1));
    }
    row.querySelector("button").setAttribute("aria-label", "Remove row " + (index + 1));
  }
}

function createServiceRow(record) {
  const row = document.createElement("tr");
  for (const { name, inputMode, pattern, list, limit } of columns) {
    const input = document.createElement("input");
    input.name = name;
    input.required = name !== "version";
    input.value = typeof record[name] === "string" || typeof record[name] === "number"
      ? String(record[name])
      : "";
    if (inputMode) input.inputMode = inputMode;
    if (pattern) input.pattern = pattern;
    if (limit) input.maxLength = limit;
    if (list) input.setAttribute("list", list);
    row.insertCell().append(input);
  }
  const remove = document.createElement("button");
  remove.type = "button";
  remove.textContent = "Remove";
  remove.addEventListener("click", () => {
    const next = row.nextElementSibling || row.previousElementSibling;
    row.remove();
    updateInventoryControls();
    (next?.querySelector("button") || addService).focus();
    inventoryStatus.textContent = "Row removed. Analyze the inventory to update your results.";
  });
  row.insertCell().append(remove);
  return row;
}

function readInventoryPreview() {
  return Array.from(inventoryRows.rows, (row) => {
    const record = Object.fromEntries(columns.map(({ name }) => [
      name, row.querySelector('[name="' + name + '"]').value.trim(),
    ]));
    record.port = Number(record.port);
    return record;
  });
}

addService.addEventListener("click", () => {
  const row = createServiceRow({ protocol: "tcp", encrypted: "unknown" });
  inventoryRows.append(row);
  updateInventoryControls();
  row.querySelector("input").focus();
});

inventoryRows.addEventListener("input", () => {
  inventoryStatus.textContent = "Preview edited. Analyze the inventory to update your results.";
});

async function readInventoryFile(file) {
  if (file.size > maxInventoryBytes) throw new Error("The inventory file exceeds 256 KB.");
  if (file.name.toLowerCase().endsWith(".csv")) {
    const response = await fetch(inventoryForm.dataset.csvUrl, {
      method: "POST",
      headers: { "Content-Type": "text/csv; charset=utf-8" },
      body: file,
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error);
    return payload.services;
  }

  try {
    const records = JSON.parse((await file.text()).replace(/^\uFEFF/, ""));
    if (Array.isArray(records) && records.length && records.every((record) =>
      record && typeof record === "object" && !Array.isArray(record))) {
      return records;
    }
  } catch {
    // Use the same actionable message for malformed JSON and the wrong shape.
  }
  throw new Error("Choose a CSV file or a JSON file containing an array of service records.");
}

inventoryFile.addEventListener("change", async () => {
  const file = inventoryFile.files[0];
  if (!file) return;
  importingInventory = true;
  inventoryFile.disabled = true;
  updateInventoryControls();
  try {
    const records = await readInventoryFile(file);
    if (records.length + inventoryRows.rows.length > maxServices) {
      throw new Error("The preview can hold up to 1,000 services. Remove rows before importing.");
    }
    inventoryRows.append(...records.map(createServiceRow));
    inventoryStatus.textContent = records.length + " imported. Review the rows before analyzing.";
  } catch (error) {
    inventoryStatus.textContent = error instanceof TypeError
      ? "Could not reach the local server to import the CSV."
      : error.message;
  } finally {
    importingInventory = false;
    inventoryFile.disabled = false;
    inventoryFile.value = "";
    updateInventoryControls();
  }
});
