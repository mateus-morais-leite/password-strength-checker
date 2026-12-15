"use strict";

const MAX_LENGTH = 256;
const DEBOUNCE_MS = 220;

const STRENGTH_LEVEL_MAP = Object.freeze({
  "Muito Fraca": "very-weak",
  "Fraca": "weak",
  "Média": "medium",
  "Forte": "strong",
  "Muito Forte": "very-strong",
});

const CRITERIA_LABELS = Object.freeze([
  ["min_length_met", "Pelo menos 12 caracteres"],
  ["has_lowercase", "Letras minúsculas (a–z)"],
  ["has_uppercase", "Letras maiúsculas (A–Z)"],
  ["has_digit", "Números (0–9)"],
  ["has_special", "Caracteres especiais (!@#...)"],
]);

const elements = {
  form: document.getElementById("analyzer-form"),
  input: document.getElementById("password-input"),
  toggleBtn: document.getElementById("toggle-visibility"),
  clearBtn: document.getElementById("clear-btn"),
  breachToggle: document.getElementById("check-breach-toggle"),
  charCounter: document.getElementById("char-counter"),
  errorBanner: document.getElementById("error-banner"),
  emptyState: document.getElementById("empty-state"),
  resultsContainer: document.getElementById("results-container"),
  strengthBadge: document.getElementById("strength-badge"),
  scoreValue: document.getElementById("score-value"),
  strengthBar: document.getElementById("strength-bar"),
  metricLength: document.getElementById("metric-length"),
  metricEntropy: document.getElementById("metric-entropy"),
  metricCharset: document.getElementById("metric-charset"),
  metricFindings: document.getElementById("metric-findings"),
  classesCount: document.getElementById("classes-count"),
  criteriaList: document.getElementById("criteria-list"),
  findingsList: document.getElementById("findings-list"),
  breachBox: document.getElementById("breach-box"),
  breachMessage: document.getElementById("breach-message"),
  entropyNote: document.getElementById("entropy-note"),
  reasonsList: document.getElementById("reasons-list"),
  recommendationsList: document.getElementById("recommendations-list"),
};

let debounceTimer = null;
let activeController = null;

function clearElement(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function showError(message) {
  elements.errorBanner.textContent = message;
  elements.errorBanner.classList.remove("hidden");
}

function hideError() {
  elements.errorBanner.textContent = "";
  elements.errorBanner.classList.add("hidden");
}

function updateCounter(length) {
  elements.charCounter.textContent = `${length} / ${MAX_LENGTH} caracteres`;
}

function resetView() {
  hideError();
  elements.resultsContainer.classList.add("hidden");
  elements.emptyState.classList.remove("hidden");
}

function renderCriteria(criteria) {
  clearElement(elements.criteriaList);
  elements.classesCount.textContent = `${criteria.character_classes_count} / 4 classes`;

  for (const [key, label] of CRITERIA_LABELS) {
    const met = Boolean(criteria[key]);
    const item = document.createElement("li");
    item.className = "criteria-item";
    item.dataset.met = String(met);

    const textSpan = document.createElement("span");
    textSpan.textContent = label;

    const statusSpan = document.createElement("span");
    statusSpan.className = "criteria-status";
    statusSpan.textContent = met ? "Atendido" : "Pendente";

    item.append(textSpan, statusSpan);
    elements.criteriaList.appendChild(item);
  }
}

function renderFindings(findings) {
  clearElement(elements.findingsList);

  if (!findings.length) {
    const cleanItem = document.createElement("li");
    cleanItem.className = "finding-clean";
    cleanItem.textContent =
      "Nenhum padrão previsível conhecido foi detectado na análise offline.";
    elements.findingsList.appendChild(cleanItem);
    return;
  }

  for (const finding of findings) {
    const item = document.createElement("li");
    item.className = "finding-item";

    const msgSpan = document.createElement("span");
    msgSpan.textContent = finding.message;

    const penaltySpan = document.createElement("span");
    penaltySpan.className = "finding-penalty";
    penaltySpan.textContent = `-${finding.penalty} pts`;

    item.append(msgSpan, penaltySpan);
    elements.findingsList.appendChild(item);
  }
}

function renderTextList(container, items) {
  clearElement(container);
  for (const text of items) {
    const li = document.createElement("li");
    li.textContent = text;
    container.appendChild(li);
  }
}

function renderAnalysis(data) {
  const levelKey = STRENGTH_LEVEL_MAP[data.strength] || "none";

  elements.strengthBadge.textContent = data.strength;
  elements.strengthBadge.dataset.level = levelKey;

  elements.scoreValue.textContent = String(data.score);
  elements.strengthBar.value = data.score;
  elements.strengthBar.dataset.level = levelKey;

  elements.metricLength.textContent = `${data.length} car.`;
  elements.metricEntropy.textContent = `${data.entropy.bits.toFixed(1)} bits`;
  elements.metricCharset.textContent = `${data.entropy.charset_size} símb.`;
  elements.metricFindings.textContent = String(data.findings.length);

  elements.entropyNote.textContent = data.entropy.limitation_note;

  if (data.breach) {
    elements.breachBox.dataset.status = data.breach.status;
    elements.breachMessage.textContent = data.breach.message;
  }

  renderCriteria(data.criteria);
  renderFindings(data.findings);
  renderTextList(elements.reasonsList, data.reasons);
  renderTextList(elements.recommendationsList, data.recommendations);

  elements.emptyState.classList.add("hidden");
  elements.resultsContainer.classList.remove("hidden");
}

async function analyzePassword(password, checkBreach = false) {
  if (!password) {
    resetView();
    return;
  }

  if (activeController) {
    activeController.abort();
  }
  activeController = new AbortController();

  try {
    const response = await fetch("/api/v1/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password, check_breach: checkBreach }),
      cache: "no-store",
      signal: activeController.signal,
    });

    const data = await response.json();

    if (!response.ok) {
      showError(data.detail || "Não foi possível analisar a senha informada.");
      return;
    }

    hideError();
    renderAnalysis(data);
  } catch (error) {
    if (error.name === "AbortError") {
      return;
    }
    showError("Erro ao comunicar com o servidor local. Verifique se a aplicação está em execução.");
  }
}

elements.form.addEventListener("submit", (event) => {
  event.preventDefault();
  clearTimeout(debounceTimer);
  const value = elements.input.value;
  if (!value) {
    resetView();
    showError("Digite uma senha para realizar a análise.");
    return;
  }
  // A consulta externa (HIBP) só ocorre sob ação explícita de envio, nunca a cada tecla.
  analyzePassword(value, Boolean(elements.breachToggle.checked));
});

elements.input.addEventListener("input", () => {
  const value = elements.input.value;
  updateCounter(value.length);
  clearTimeout(debounceTimer);

  if (!value) {
    if (activeController) {
      activeController.abort();
    }
    resetView();
    return;
  }

  debounceTimer = setTimeout(() => {
    analyzePassword(value, false);
  }, DEBOUNCE_MS);
});

elements.toggleBtn.addEventListener("click", () => {
  const isHidden = elements.input.type === "password";
  elements.input.type = isHidden ? "text" : "password";
  elements.toggleBtn.textContent = isHidden ? "Ocultar" : "Mostrar";
  elements.toggleBtn.setAttribute("aria-label", isHidden ? "Ocultar senha" : "Mostrar senha");
  elements.toggleBtn.setAttribute("aria-pressed", String(isHidden));
});

elements.clearBtn.addEventListener("click", () => {
  clearTimeout(debounceTimer);
  if (activeController) {
    activeController.abort();
  }
  elements.input.value = "";
  elements.input.type = "password";
  elements.toggleBtn.textContent = "Mostrar";
  elements.toggleBtn.setAttribute("aria-label", "Mostrar senha");
  elements.toggleBtn.setAttribute("aria-pressed", "false");
  updateCounter(0);
  resetView();
  elements.input.focus();
});
