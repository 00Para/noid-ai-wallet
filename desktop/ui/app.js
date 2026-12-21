"use strict";
/**
 * NOID AI Wallet — Consumer & Pro Desktop UI Renderer.
 * Security invariants:
 * - Zero raw HTML injection sinks (100% createElement + textContent).
 * - Zero inline style mutations (native progress elements and CSS classes only).
 * - All privileged actions go strictly through `window.noidWallet` preload bridge.
 */

(function () {
  const api = window.noidWallet;
  const UI_MODE_KEY = "noid_ui_mode";
  const BLOCK_TIME_SEC = 30;
  const BLOCKS_PER_DAY = 2880;
  const MAX_PERIOD_BLOCKS = 259200; // ~90 days
  const SINGLE_WINDOW_DEFAULT_BLOCKS = 20160; // 7 days

  let currentState = null;
  let activeMcpClient = "claudeDesktop";
  let custodyMode = "generate";
  let pendingColdAction = null;
  let selectedPresetKey = "starter";
  let cadenceMode = "single"; // "single" | "fixed" | "custom"
  let selectedPeriodBlocks = SINGLE_WINDOW_DEFAULT_BLOCKS;
  let refreshInFlight = false;
  let creatingNewVault = false;
  let policyDirty = false;
  let alertsDirty = false;
  let rpcFieldInitialized = false;
  let startHeightDirty = false;
  let recoverAtUserEdited = false;
  let wizardUserEdited = false;
  let hasSyncedLiveTipInSetup = false;
  let lastKnownLiveTip = 0;
  let uiMode = loadUiMode();
  const expandedProofKeys = new Set();

  const PRESETS = {
    starter: {
      name: "Starter",
      label: "Starter Vault",
      budget: "25",
      reserve: "10",
      days: 7,
      cadenceMode: "single",
      period: SINGLE_WINDOW_DEFAULT_BLOCKS,
    },
    daily: {
      name: "Daily Bot",
      label: "Daily Bot",
      budget: "50",
      reserve: "10",
      days: 7,
      cadenceMode: "fixed",
      period: BLOCKS_PER_DAY,
    },
    custom: {
      name: "Custom",
      label: "Custom Vault",
      budget: "25",
      reserve: "10",
      days: 7,
      cadenceMode: "single",
      period: SINGLE_WINDOW_DEFAULT_BLOCKS,
    },
  };

  const $ = (id) => document.getElementById(id);

  function loadUiMode() {
    try {
      const saved = window.localStorage.getItem(UI_MODE_KEY);
      return saved === "pro" ? "pro" : "simple";
    } catch {
      return "simple";
    }
  }

  function applyUiMode(mode, persist = true) {
    uiMode = mode === "pro" ? "pro" : "simple";
    document.body.setAttribute("data-ui-mode", uiMode);
    if (persist) {
      try {
        window.localStorage.setItem(UI_MODE_KEY, uiMode);
      } catch {
        // ignore storage errors
      }
    }
    const toggle = $("ui-mode-toggle");
    if (toggle) {
      toggle.querySelectorAll(".mode-btn").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.mode === uiMode);
      });
    }
    const paranoidBtn = $("btn-paranoid");
    if (paranoidBtn) {
      paranoidBtn.textContent = uiMode === "pro" ? "Paranoid Lock" : "Master Panic";
    }
    const paranoidTitle = $("paranoid-modal-title");
    if (paranoidTitle) {
      paranoidTitle.textContent = uiMode === "pro" ? "Master Panic & Paranoid Bunker" : "Master Panic";
    }
    // Returning to Simple mode exits Pro-only tabs cleanly.
    if (uiMode === "simple") {
      const contractsHidden = $("tab-contracts").classList.contains("hidden");
      const alertsHidden = $("tab-alerts").classList.contains("hidden");
      if (!contractsHidden || !alertsHidden) {
        switchView("overview");
      }
    }
    if (currentState && currentState.hasVault) {
      updateNodeLabel(currentState);
      renderBackupStatus(currentState);
      renderMaxRiskAndBudget(currentState);
      renderFinality(currentState);
      renderRecoveryMeta(currentState);
      renderBunkers(currentState.bunkers || []);
      renderActivity(currentState.receipts, currentState.auditEvents);
    }
  }

  function showToast(msg, tone) {
    const node = $("toast");
    node.textContent = msg;
    node.className = tone ? `toast ${tone}` : "toast";
    node.classList.remove("hidden");
    clearTimeout(showToast._t);
    const delay = tone === "alarm" || tone === "warn" ? 7000 : 3800;
    showToast._t = setTimeout(() => node.classList.add("hidden"), delay);
  }

  function showStatusBanner(msg, tone = "safe") {
    const banner = $("status-alert-banner");
    const text = $("status-alert-text");
    text.textContent = msg;
    banner.className = tone === "alarm" ? "alert-banner alarm" : tone === "warn" ? "alert-banner warn" : "alert-banner";
    banner.classList.remove("hidden");
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  /**
   * Plain-English duration estimate from block count (nominal 30s/block).
   */
  function formatBlocksHuman(blocks) {
    const b = Number(blocks) || 0;
    if (b <= 0) return "Now";
    if (b < 2) return "~30 sec";
    if (b < 120) {
      const mins = Math.max(1, Math.round((b * BLOCK_TIME_SEC) / 60));
      return mins >= 60 ? "~1 hr" : `~${mins} min`;
    }
    if (b < 5760) {
      const hrs = (b * BLOCK_TIME_SEC) / 3600;
      const rounded = hrs < 10 ? Math.round(hrs * 10) / 10 : Math.round(hrs);
      return `~${rounded} hr`;
    }
    const days = (b * BLOCK_TIME_SEC) / 86400;
    const rounded = days < 10 ? Math.round(days * 10) / 10 : Math.round(days);
    return `~${rounded} days`;
  }

  function formatRelativeTime(isoStr) {
    if (!isoStr) return "never";
    const ms = Date.parse(isoStr);
    if (!Number.isFinite(ms)) return "recently";
    const diffSec = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (diffSec < 60) return "just now";
    if (diffSec < 3600) return `${Math.round(diffSec / 60)} min ago`;
    if (diffSec < 86400) return `${Math.round(diffSec / 3600)} hr ago`;
    return `${Math.round(diffSec / 86400)} days ago`;
  }

  function formatNoidNumber(num) {
    const n = Number(num);
    if (!Number.isFinite(n)) return "0";
    if (n === 0) return "0";
    if (Number.isInteger(n)) return n.toLocaleString();
    return Number(n.toFixed(4)).toLocaleString();
  }

  function formatNoidDisplay(raw) {
    if (raw === null || raw === undefined) return "0";
    const s = String(raw).trim();
    if (!/^\d+(?:\.\d+)?$/.test(s)) return s;
    const [whole, frac] = s.split(".");
    const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    const cleanFrac = frac ? frac.replace(/0+$/, "") : "";
    return cleanFrac ? `${grouped}.${cleanFrac}` : grouped;
  }

  function formatMicroToNoidDisplay(microStr) {
    const v = BigInt(microStr);
    const whole = v / 1_000_000n;
    const frac = (v % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "");
    const grouped = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    return frac ? `${grouped}.${frac}` : grouped;
  }

  function humanizeMicroNoidText(text) {
    return String(text || "").replace(/(?<![\d.,])(\d+)\s*(?:μNOID|uNOID|micronoid)\b/gi, (_m, digits) => {
      try {
        return `${formatMicroToNoidDisplay(digits)} NOID`;
      } catch {
        return _m;
      }
    });
  }

  function switchView(tab) {
    if (creatingNewVault && currentState && currentState.hasVault) {
      creatingNewVault = false;
      $("view-setup").classList.add("hidden");
      $("view-dashboard").classList.remove("hidden");
    }
    $("tab-overview").classList.toggle("hidden", tab !== "overview");
    $("tab-contracts").classList.toggle("hidden", tab !== "contracts");
    $("tab-alerts").classList.toggle("hidden", tab !== "alerts");
    $("main-nav").querySelectorAll(".nav-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
  }

  function isPlainDecimalNoid(raw) {
    return /^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,6})?$/.test(String(raw || "").trim());
  }

  function computeEffectivePeriodBlocks() {
    const startH = Number($("f-start-height").value) || 381330;
    const recH = Number($("f-recover-at").value) || startH + SINGLE_WINDOW_DEFAULT_BLOCKS;
    const lifeBlocks = Math.max(18, recH - startH);
    if (cadenceMode === "single") {
      return lifeBlocks;
    }
    if (cadenceMode === "custom") {
      return resolveCustomCadenceBlocks();
    }
    return Math.max(18, selectedPeriodBlocks);
  }

  function syncLifetimeConstraints() {
    const lifeInput = $("f-lifetime-days");
    const capNote = $("f-lifetime-cap-note");
    const isSingleMode = cadenceMode === "single";
    lifeInput.max = isSingleMode ? "90" : "3650";
    $("lifetime-chips").querySelectorAll(".quick-chip").forEach((chip) => {
      const days = Number(chip.dataset.days);
      chip.disabled = isSingleMode && days > 90;
    });
    if (capNote) {
      capNote.classList.toggle("hidden", !isSingleMode);
    }
    if (isSingleMode && Number(lifeInput.value) > 90) {
      lifeInput.value = "90";
      $("lifetime-chips").querySelectorAll(".quick-chip").forEach((chip) => {
        chip.classList.toggle("active", Number(chip.dataset.days) === 90);
      });
      const startH = Number($("f-start-height").value) || 381330;
      $("f-recover-at").value = String(startH + 90 * BLOCKS_PER_DAY);
    }
  }

  function liveTipFromState(state) {
    if (!state || !state.nodeOnline) return 0;
    const rawTip = state.hasVault
      ? state.status && state.status.current_tip
      : state.nodeTip;
    const tip = Number(rawTip);
    return Number.isInteger(tip) && tip > 0 ? tip : 0;
  }

  function currentKnownLiveTip() {
    const liveTip = liveTipFromState(currentState);
    return liveTip > 0 ? liveTip : lastKnownLiveTip;
  }

  function syncWizardLiveTip(state, liveTip) {
    if (!state || !state.nodeOnline || !(liveTip > 0)) return;
    if (
      !startHeightDirty &&
      (!hasSyncedLiveTipInSetup || (!wizardUserEdited && currentOnboardingStep() < 2))
    ) {
      $("f-start-height").value = String(liveTip);
      const existingRec = Number($("f-recover-at").value) || 0;
      const keepCustomRecover = recoverAtUserEdited && existingRec > liveTip;
      updateSetupSpecPreview(!keepCustomRecover);
      if (currentOnboardingStep() === 2) {
        const recH = Number($("f-recover-at").value) || liveTip + SINGLE_WINDOW_DEFAULT_BLOCKS;
        const lifeHuman = formatBlocksHuman(Math.max(1, recH - liveTip));
        $("step2-cold-guidance").textContent =
          `Keep your cold recovery key on a separate or offline device. Cold recovery unlocks in ${lifeHuman} — not before. Nobody can unlock or sweep funds early.`;
      } else if (currentOnboardingStep() === 3) {
        updateReviewSummary();
      }
      hasSyncedLiveTipInSetup = true;
    }
  }

  function validateStep1() {
    const label = $("f-label").value.trim();
    if (!label) {
      showToast("Enter a Vault Label.", "warn");
      $("f-label").focus();
      return false;
    }
    const budgetRaw = $("f-budget").value.trim();
    if (!isPlainDecimalNoid(budgetRaw) || parseFloat(budgetRaw) <= 0) {
      showToast("Budget per window must be a positive NOID amount (up to 6 decimals).", "warn");
      $("f-budget").focus();
      return false;
    }
    const reserveRaw = $("f-reserve").value.trim();
    if (!isPlainDecimalNoid(reserveRaw) || parseFloat(reserveRaw) < 0.03) {
      showToast("Protected Reserve Floor must be at least 0.03 NOID so cold L1 recovery can always sweep.", "warn");
      $("f-reserve").focus();
      return false;
    }
    const startH = Number($("f-start-height").value);
    const recH = Number($("f-recover-at").value);
    if (!Number.isInteger(startH) || startH < 1) {
      showToast("Start Block Height must be a positive whole number.", "warn");
      return false;
    }
    if (!Number.isInteger(recH) || recH <= startH) {
      showToast("Cold Recovery Height must be strictly greater than Start Block Height.", "warn");
      return false;
    }
    const liveTip = currentKnownLiveTip();
    if (liveTip > 0 && recH <= liveTip) {
      showToast(
        `Recovery height (${recH}) is at or below the current block height (${liveTip}). Wait for node sync or increase the vault lifespan.`,
        "alarm"
      );
      return false;
    }
    selectedPeriodBlocks = computeEffectivePeriodBlocks();
    if (!Number.isInteger(selectedPeriodBlocks) || selectedPeriodBlocks < 18) {
      showToast("Budget window must be at least 18 blocks (~9 min).", "warn");
      return false;
    }
    if (selectedPeriodBlocks > MAX_PERIOD_BLOCKS) {
      showToast(
        cadenceMode === "single"
          ? "Single-window vaults support up to 90 days (259,200 blocks). Choose Recurring Period for longer lifespans."
          : "Recurring budget period supports up to 90 days (259,200 blocks). Choose a shorter window.",
        "warn"
      );
      return false;
    }
    return true;
  }

  function validateStep2() {
    const recPass = $("f-rec-pass").value;
    const recAddr = $("f-rec-addr").value.trim();
    if (custodyMode === "generate") {
      if (recPass.length < 8) {
        showToast("Cold recovery passphrase must be at least 8 characters.", "warn");
        $("f-rec-pass").focus();
        return false;
      }
    } else if (!recAddr) {
      showToast("Enter your existing cold Parano1d address (o1... or noid1...).", "warn");
      $("f-rec-addr").focus();
      return false;
    }
    return true;
  }

  function currentOnboardingStep() {
    if (!$("onboard-step-1").classList.contains("hidden")) return 1;
    if (!$("onboard-step-2").classList.contains("hidden")) return 2;
    return 3;
  }

  function updateReviewSummary() {
    const preset = PRESETS[selectedPresetKey] || PRESETS.custom;
    const label = $("f-label").value.trim() || "Agent Vault";
    const budgetVal = parseFloat($("f-budget").value) || 0;
    const reserveVal = parseFloat($("f-reserve").value) || 0;
    const startH = Number($("f-start-height").value) || 381330;
    const recH = Number($("f-recover-at").value) || startH + SINGLE_WINDOW_DEFAULT_BLOCKS;
    const spanBlocks = Math.max(1, recH - startH);
    const periodBlocks = computeEffectivePeriodBlocks();
    const isSingle = periodBlocks >= spanBlocks;
    const windows = Math.max(1, Math.ceil(spanBlocks / periodBlocks));
    const totalRisk = budgetVal * windows;

    $("rev-label").textContent = `${preset.name} · ${label}`;
    $("rev-budget").textContent = isSingle
      ? `${formatNoidNumber(budgetVal)} NOID (single window)`
      : `${formatNoidNumber(budgetVal)} NOID / ${formatBlocksHuman(periodBlocks)}`;
    $("rev-reserve").textContent = `${formatNoidNumber(reserveVal)} NOID (locked for cold recovery)`;
    $("rev-max-risk").textContent = isSingle
      ? `${formatNoidNumber(budgetVal)} NOID total`
      : `~${formatNoidNumber(totalRisk)} NOID across ${windows} windows (up to balance minus reserve)`;
    $("rev-max-risk").className = isSingle ? "spec-v c-safe" : "spec-v c-due";
    $("rev-lifespan").textContent = formatBlocksHuman(spanBlocks);
    $("rev-custody").textContent =
      custodyMode === "external"
        ? `External cold address (${$("f-rec-addr").value.trim().slice(0, 12)}…)`
        : "New local cold wallet (passphrase never saved)";
  }

  function setOnboardingStep(step) {
    if (step >= 2) {
      wizardUserEdited = true;
    }
    $("onboard-step-1").classList.toggle("hidden", step !== 1);
    $("onboard-step-2").classList.toggle("hidden", step !== 2);
    $("onboard-step-3").classList.toggle("hidden", step !== 3);
    $("step-chip-1").classList.toggle("active", step === 1);
    $("step-chip-2").classList.toggle("active", step === 2);
    $("step-chip-3").classList.toggle("active", step === 3);
    if (step === 2) {
      const startH = Number($("f-start-height").value) || 381330;
      const recH = Number($("f-recover-at").value) || startH + SINGLE_WINDOW_DEFAULT_BLOCKS;
      const lifeHuman = formatBlocksHuman(Math.max(1, recH - startH));
      $("step2-cold-guidance").textContent =
        `Keep your cold recovery key on a separate or offline device. Cold recovery unlocks in ${lifeHuman} — not before. Nobody can unlock or sweep funds early.`;
    }
    if (step === 3) {
      updateReviewSummary();
    }
  }

  function daysHoursToBlocks(daysRaw, hoursRaw, minBlocks = 20, maxDays = 3650) {
    const d = Math.max(0, Math.min(maxDays, Math.floor(Number(daysRaw) || 0)));
    const h = Math.max(0, Math.min(23, Math.floor(Number(hoursRaw) || 0)));
    const total = d * BLOCKS_PER_DAY + h * 120;
    return Math.max(minBlocks, total);
  }

  function resolveCustomCadenceBlocks() {
    const val = Math.max(1, Math.floor(Number($("f-cadence-val").value) || 1));
    const unit = $("f-cadence-unit").value;
    if (unit === "days") return val * BLOCKS_PER_DAY;
    if (unit === "hours") return val * 120;
    return Math.max(18, val);
  }

  function updateSetupSpecPreview(syncLifetimeToRecover = false) {
    const startH = Number($("f-start-height").value) || 381330;
    const lifeDays = Math.max(1, Math.min(3650, Math.floor(Number($("f-lifetime-days").value) || 7)));
    if (syncLifetimeToRecover) {
      $("f-recover-at").value = String(startH + lifeDays * BLOCKS_PER_DAY);
    }
    const recH = Number($("f-recover-at").value) || startH + lifeDays * BLOCKS_PER_DAY;
    const recDelta = Math.max(1, recH - startH);
    selectedPeriodBlocks = computeEffectivePeriodBlocks();

    const budgetStr = ($("f-budget").value || "0").trim();
    const reserveStr = ($("f-reserve").value || "0").trim();
    const budgetVal = parseFloat(budgetStr) || 0;
    const reserveVal = parseFloat(reserveStr) || 0;
    const isSingle = selectedPeriodBlocks >= recDelta;
    const windows = Math.max(1, Math.ceil(recDelta / selectedPeriodBlocks));
    const totalRisk = budgetVal * windows;
    const cadHuman = formatBlocksHuman(selectedPeriodBlocks);
    const lifeHuman = formatBlocksHuman(recDelta);

    $("f-lifetime-hint").textContent = `${lifeHuman} · ${recDelta.toLocaleString()} blocks`;
    $("spec-cap").textContent = budgetStr || "0";
    $("spec-reserve").textContent = reserveStr || "0";
    $("spec-cadence").textContent = isSingle ? `${lifeHuman} (single)` : cadHuman;
    $("spec-recover").textContent = lifeHuman;
    $("setup-l1-hint").textContent =
      `Window: ${cadHuman} (${selectedPeriodBlocks.toLocaleString()} blocks) · Recovery: ${lifeHuman} (+${recDelta.toLocaleString()} blocks)`;

    const riskBox = $("setup-risk-banner");
    const riskPill = $("setup-max-risk-pill");
    const riskDesc = $("setup-max-risk-desc");
    const specRisk = $("spec-max-risk");

    $("setup-lifespan-pill").textContent = `Vault lifespan: ${lifeHuman}`;

    if (isSingle) {
      riskBox.classList.remove("multi-window");
      riskPill.className = "chip chip-safe";
      riskPill.textContent = `MAX RISK: ${formatNoidNumber(budgetVal)} NOID TOTAL`;
      riskDesc.textContent =
        `Single-window vault: zero period resets. Even if the hot key is compromised, it can spend at most ${formatNoidNumber(budgetVal)} NOID total and never touch your ${formatNoidNumber(reserveVal)} NOID reserve floor.`;
      specRisk.textContent = `${formatNoidNumber(budgetVal)} NOID total`;
      specRisk.className = "spec-v c-safe";
    } else {
      riskBox.classList.add("multi-window");
      riskPill.className = "chip chip-due";
      riskPill.textContent = `MAX RISK: ${formatNoidNumber(budgetVal)}/${cadHuman} · ~${formatNoidNumber(totalRisk)} TOTAL`;
      const resets = Math.max(0, windows - 1);
      riskDesc.textContent =
        `Recurring window: ${windows} spending windows (${resets} ${resets === 1 ? "reset" : "resets"}) over ${lifeHuman}. Worst-case hot-key exposure is up to ~${formatNoidNumber(totalRisk)} NOID (or your funded balance minus the ${formatNoidNumber(reserveVal)} NOID reserve floor).`;
      specRisk.textContent = `~${formatNoidNumber(totalRisk)} NOID (${windows} windows)`;
      specRisk.className = "spec-v c-due";
    }
  }

  function updateBunkerPreview() {
    const d = Math.max(0, Math.min(3650, Math.floor(Number($("b-days").value) || 0)));
    const h = Math.max(0, Math.min(23, Math.floor(Number($("b-hours").value) || 0)));
    const blocks = daysHoursToBlocks(d, h, 20, 3650);
    const tip = (currentState && currentState.status && currentState.status.current_tip) || 381330;
    const unlockH = tip + blocks;
    const human = formatBlocksHuman(blocks);
    $("b-lock-preview").textContent =
      `Lock: ${human} (${blocks.toLocaleString()} blocks · unlocks #${unlockH.toLocaleString()}) · Zero early exit`;
  }

  function updateEscrowPreview() {
    const d = Math.max(0, Math.min(90, Math.floor(Number($("esc-days").value) || 0)));
    const h = Math.max(0, Math.min(23, Math.floor(Number($("esc-hours").value) || 0)));
    const blocks = Math.min(259200, daysHoursToBlocks(d, h, 20, 90));
    const human = formatBlocksHuman(blocks);
    $("esc-preview").textContent =
      `Expires in ${human} (${blocks.toLocaleString()} blocks) · Cold refund unlocks after expiry`;
  }

  function updateSubPreview() {
    const d = Math.max(0, Math.min(90, Math.floor(Number($("sub-days").value) || 0)));
    const h = Math.max(0, Math.min(23, Math.floor(Number($("sub-hours").value) || 0)));
    const pBlocks = Math.min(259200, daysHoursToBlocks(d, h, 18, 90));
    const cycles = Math.max(1, Math.min(52, Math.floor(Number($("sub-cycles").value) || 1)));
    const rate = parseFloat($("sub-rate").value);
    const feeNoid = (cycles + 1) * 0.0265;
    const totalStr = Number.isFinite(rate) && rate > 0
      ? `${(rate * cycles + feeNoid).toFixed(4).replace(/\.?0+$/, "")} NOID`
      : "—";
    $("sub-preview").textContent =
      `Total prefund: ${totalStr} (${cycles} × ${$("sub-rate").value || "0"} + ${feeNoid.toFixed(4)} L1 fees) · ${formatBlocksHuman(pBlocks)}/cycle (${pBlocks.toLocaleString()} blocks)`;
  }

  function renderQrInto(container, text) {
    clearEl(container);
    if (!text || !window.No1dQr || typeof window.No1dQr.renderSvgElement !== "function") return;
    try {
      const svg = window.No1dQr.renderSvgElement(text, { margin: 2 });
      container.appendChild(svg);
    } catch {
      container.appendChild(el("span", "micro", "QR UNAVAILABLE"));
    }
  }

  function renderApprovals(tickets) {
    const zone = $("approval-zone");
    clearEl(zone);
    if (!tickets || tickets.length === 0) {
      zone.classList.add("hidden");
      return;
    }
    zone.classList.remove("hidden");
    for (const t of tickets) {
      const card = el("div", "approval-banner");
      const info = el("div");
      const secsLeft = Math.max(0, Math.round((t.expires_at_ms - Date.now()) / 1000));
      info.appendChild(
        el(
          "div",
          "approval-title",
          `APPROVAL REQUIRED · ${t.amount_noid} NOID · ${t.vault_id} (#${t.id.slice(0, 8)} · ${secsLeft}s left)`
        )
      );
      const lockSuffix = t.lock_blocks ? ` · Lock ${formatBlocksHuman(t.lock_blocks)}` : "";
      const contractTag = t.contract_type
        ? `${t.contract_type.toUpperCase()} → ${t.counterparty || t.to}${lockSuffix}`
        : `To: ${t.to}`;
      info.appendChild(
        el("div", "approval-meta mono", `${contractTag}${t.memo ? `  ·  ${t.memo}` : ""}`)
      );
      const actions = el("div", "row");
      const btnApprove = el("button", "btn-primary btn-sm", "Approve");
      const btnReject = el("button", "btn-danger btn-sm", "Reject");
      btnApprove.addEventListener("click", async () => {
        try {
          await api.decideApproval(t.id, true);
          showToast("Payment approved.");
          await refresh();
        } catch (e) {
          showToast(e.message || "Approval failed", "alarm");
        }
      });
      btnReject.addEventListener("click", async () => {
        try {
          await api.decideApproval(t.id, false);
          showToast("Payment rejected.");
          await refresh();
        } catch (e) {
          showToast(e.message || "Reject failed", "alarm");
        }
      });
      actions.appendChild(btnApprove);
      actions.appendChild(btnReject);
      card.appendChild(info);
      card.appendChild(actions);
      zone.appendChild(card);
    }
  }

  function renderActivity(receipts, auditEvents) {
    const feed = $("activity-feed");
    clearEl(feed);

    const items = [];
    for (const r of receipts || []) {
      const shortTo = r.to ? `${r.to.slice(0, 12)}…${r.to.slice(-6)}` : "unknown";
      items.push({
        ts: r.finalized_at_unix || 0,
        blocked: false,
        chipClass: r.kind === "recover" ? "chip chip-due" : "chip chip-safe",
        badge: r.kind === "recover" ? "SWEEP" : "PAID",
        amount: `${formatNoidDisplay(r.amount_noid)} NOID`,
        detail: `${shortTo}${r.memo ? ` · ${r.memo}` : ""}`,
        proof: {
          txid: r.txid || null,
          block_hash: r.block_hash || null,
          opening_sha256: r.opening_sha256 || null,
          to: r.to || null,
          fee: r.fee_noid ? `${formatNoidDisplay(r.fee_noid)} NOID` : null,
          detail: r.memo || "Finalized on Parano1d L1",
        },
      });
    }
    for (const a of auditEvents || []) {
      if (
        String(a.outcome || "").startsWith("blocked") ||
        a.outcome === "approval_required" ||
        a.event === "tripwire_auto_freeze" ||
        a.event === "simulated_prompt_injection"
      ) {
        const rawDetail = String(a.detail || a.outcome || "Refused by guardrail");
        const cleanDetail = humanizeMicroNoidText(rawDetail);
        items.push({
          ts: a.timestamp_unix || 0,
          blocked: true,
          chipClass:
            a.outcome === "approval_required" || a.event === "simulated_prompt_injection"
              ? "chip chip-due"
              : "chip chip-alarm",
          badge:
            a.event === "tripwire_auto_freeze"
              ? "TRIPWIRE"
              : a.event === "simulated_prompt_injection"
              ? "SIM BLOCKED"
              : "BLOCKED",
          amount: a.amount_noid ? `${formatNoidDisplay(a.amount_noid)} NOID` : "—",
          detail: cleanDetail,
          proof: {
            txid: a.txid || null,
            block_hash: null,
            opening_sha256: null,
            to: a.to || null,
            fee: null,
            detail: cleanDetail,
            raw_detail: rawDetail !== cleanDetail ? rawDetail : null,
          },
        });
      }
    }

    items.sort((a, b) => b.ts - a.ts);

    if (items.length === 0) {
      const empty = el("div", "ledger-empty");
      const ghost = el("div", "ghostrows");
      ghost.appendChild(document.createElement("i"));
      ghost.appendChild(document.createElement("i"));
      ghost.appendChild(document.createElement("i"));
      empty.appendChild(ghost);
      empty.appendChild(
        el(
          "div",
          "mono dim",
          uiMode === "pro"
            ? "No L1 executions yet. Deposit NOID, connect your AI client on the right, or click 'Test Guardrail' above."
            : "No payments yet. Deposit NOID and connect your AI client on the right to start."
        )
      );
      feed.appendChild(empty);
      return;
    }

    for (const it of items.slice(0, 40)) {
      const rowKey = `${it.ts}|${it.badge}|${it.proof.txid || ""}|${it.amount}|${it.detail}`;
      const row = el("div", it.blocked ? "ledger-row blocked" : "ledger-row");
      const tsStr = it.ts ? new Date(it.ts * 1000).toLocaleTimeString([], { hour12: false }) : "—";
      row.appendChild(el("span", "ledger-time", tsStr));
      const badgeWrap = el("span");
      badgeWrap.appendChild(el("span", it.chipClass, it.badge));
      row.appendChild(badgeWrap);
      row.appendChild(el("span", "ledger-amt", it.amount));
      row.appendChild(el("span", "ledger-detail", it.detail));

      feed.appendChild(row);

      // Raw L1 proof drawers are Pro-only (Simple mode shows calm human-readable receipts).
      if (uiMode === "pro") {
        const isExpanded = expandedProofKeys.has(rowKey);
        const drawer = el("div", isExpanded ? "ledger-proof pro-only" : "ledger-proof pro-only hidden");
        const addProofRow = (k, v) => {
          if (!v) return;
          const pr = el("div", "ledger-proof-row");
          pr.appendChild(el("span", "ledger-proof-k", k));
          pr.appendChild(el("span", "ledger-proof-v", v));
          drawer.appendChild(pr);
        };
        addProofRow("TARGET", it.proof.to);
        addProofRow("TXID", it.proof.txid);
        addProofRow("BLOCK HASH", it.proof.block_hash);
        addProofRow("699B OPENING SHA-256", it.proof.opening_sha256);
        addProofRow("L1 FEE", it.proof.fee);
        addProofRow("DETAIL", it.proof.detail);
        addProofRow("RAW DETAIL", it.proof.raw_detail);
        if (it.proof.txid) {
          const copyBtn = el("button", "btn-ghost btn-sm mt-2", "Copy TXID");
          copyBtn.type = "button";
          copyBtn.addEventListener("click", async (ev) => {
            ev.stopPropagation();
            await api.copyText(it.proof.txid);
            showToast("TXID copied.");
          });
          drawer.appendChild(copyBtn);
        }
        row.addEventListener("click", () => {
          const nowHidden = drawer.classList.toggle("hidden");
          if (nowHidden) expandedProofKeys.delete(rowKey);
          else expandedProofKeys.add(rowKey);
        });
        feed.appendChild(drawer);
      }
    }
  }

  function openColdSignModal(actionSpec) {
    pendingColdAction = actionSpec;
    $("cold-sign-title").textContent = actionSpec.title;
    $("cold-sign-desc").textContent = actionSpec.desc;
    $("cold-sign-pass").value = "";
    $("modal-cold-sign").classList.remove("hidden");
  }

  function renderBunkers(bunkers) {
    const sec = $("bunkers-section");
    const box = $("bunkers-list");
    clearEl(box);
    if (!bunkers || bunkers.length === 0) {
      sec.classList.add("hidden");
      return;
    }
    sec.classList.remove("hidden");
    for (const b of bunkers) {
      const row = el("div", "contract-row");
      const left = el("div");
      const eta = b.blocks_remaining != null ? formatBlocksHuman(b.blocks_remaining) : b.approx_time_remaining;
      left.appendChild(
        el(
          "span",
          b.closed ? "chip" : b.can_unlock_now ? "chip chip-safe" : "chip chip-due",
          b.closed ? "UNLOCKED" : b.can_unlock_now ? "READY" : `LOCKED · ${eta}`
        )
      );
      left.appendChild(el("div", "mono mt-2", `${b.label} · ${b.balance_noid} NOID`));
      const meta =
        uiMode === "pro"
          ? `Unlocks in ${eta} (#${Number(b.unlock_height).toLocaleString()}) · ${b.root_address.slice(0, 14)}…`
          : `Unlocks in ${eta}`;
      left.appendChild(el("div", "contract-meta", meta));
      const actions = el("div", "row");
      const btnCopy = el("button", "btn-ghost btn-sm", "Copy");
      btnCopy.type = "button";
      btnCopy.addEventListener("click", async () => {
        await api.copyText(b.root_address);
        showToast("Bunker address copied.");
      });
      actions.appendChild(btnCopy);
      if (b.can_unlock_now && !b.closed) {
        const btnUnlock = el("button", "btn-primary btn-sm", "Unlock");
        btnUnlock.type = "button";
        btnUnlock.addEventListener("click", () =>
          openColdSignModal({
            type: "bunker",
            id: b.bunker_id,
            title: `Unlock Paranoid Bunker · ${b.label}`,
            desc: `Sweep ${b.balance_noid} NOID from timelocked_vault back to cold owner address ${b.owner_address}.`,
          })
        );
        actions.appendChild(btnUnlock);
      }
      row.appendChild(left);
      row.appendChild(actions);
      box.appendChild(row);
    }
  }

  function renderContracts(contracts) {
    const escBox = $("escrows-list");
    const subBox = $("subs-list");
    clearEl(escBox);
    clearEl(subBox);

    const escrows = (contracts && contracts.escrows) || [];
    if (escrows.length === 0) {
      const empty = el("div", "ledger-empty");
      empty.appendChild(el("div", "mono dim", "No active L1 escrows. Deploy one on the left or let your AI call wallet_escrow_create."));
      escBox.appendChild(empty);
    } else {
      for (const e of escrows) {
        const row = el("div", "contract-row");
        const left = el("div");
        left.appendChild(
          el(
            "span",
            e.closed ? "chip" : e.can_refund_now ? "chip chip-due" : "chip chip-safe",
            e.status_label.replace(/_/g, " ").toUpperCase()
          )
        );
        left.appendChild(el("div", "mono mt-2", `${e.memo || e.escrow_id} · ${e.balance_noid} NOID`));
        const refundEta = e.blocks_until_refund != null ? formatBlocksHuman(e.blocks_until_refund) : e.approx_time_until_refund;
        const blockNote = e.blocks_until_refund > 0 ? ` (${Number(e.blocks_until_refund).toLocaleString()} blocks)` : "";
        left.appendChild(
          el("div", "contract-meta", `Payee ${e.payee_address.slice(0, 14)}… · Cold refund in ${refundEta}${blockNote}`)
        );
        const actions = el("div", "row");
        const btn = el("button", "btn-ghost btn-sm", "Copy Addr");
        btn.type = "button";
        btn.addEventListener("click", async () => {
          await api.copyText(e.root_address);
          showToast("Escrow funding address copied.");
        });
        actions.appendChild(btn);
        if (e.can_refund_now && !e.closed) {
          const btnRef = el("button", "btn-amber btn-sm", "Cold Refund");
          btnRef.type = "button";
          btnRef.addEventListener("click", () =>
            openColdSignModal({
              type: "escrow",
              id: e.escrow_id,
              title: `Cold Refund Escrow · ${e.escrow_id}`,
              desc: `Sweep ${e.balance_noid} NOID from expired escrow directly to your cold recovery address ${e.payer_address}.`,
            })
          );
          actions.appendChild(btnRef);
        }
        row.appendChild(left);
        row.appendChild(actions);
        escBox.appendChild(row);
      }
    }

    const subs = (contracts && contracts.subscriptions) || [];
    if (subs.length === 0) {
      const empty = el("div", "ledger-empty");
      empty.appendChild(el("div", "mono dim", "No active consensus subscriptions. Deploy one on the left or let your AI call wallet_subscribe."));
      subBox.appendChild(empty);
    } else {
      for (const s of subs) {
        const row = el("div", "contract-row");
        const left = el("div");
        const cadenceHuman = s.period_blocks != null ? formatBlocksHuman(s.period_blocks) : s.approx_period;
        left.appendChild(
          el("span", s.closed ? "chip" : "chip chip-safe", s.closed ? "CLOSED" : `${s.payment_noid} NOID / ${cadenceHuman}`)
        );
        left.appendChild(el("div", "mono mt-2", `${s.label} · ${s.balance_noid} NOID left`));
        const cancelEta = s.blocks_until_cancel != null ? formatBlocksHuman(s.blocks_until_cancel) : s.approx_time_until_cancel;
        const blockNote = s.blocks_until_cancel > 0 ? ` (${Number(s.blocks_until_cancel).toLocaleString()} blocks)` : "";
        left.appendChild(
          el("div", "contract-meta", `Paid ${s.claims_paid} cycles · Cold cancel in ${cancelEta}${blockNote}`)
        );
        const actions = el("div", "row");
        const btn = el("button", "btn-ghost btn-sm", "Copy Addr");
        btn.type = "button";
        btn.addEventListener("click", async () => {
          await api.copyText(s.current_root_address);
          showToast("Subscription address copied.");
        });
        actions.appendChild(btn);
        if (s.can_cancel_now && !s.closed) {
          const btnCan = el("button", "btn-amber btn-sm", "Cold Cancel");
          btnCan.type = "button";
          btnCan.addEventListener("click", () =>
            openColdSignModal({
              type: "sub",
              id: s.sub_id,
              title: `Cold Cancel Subscription · ${s.label}`,
              desc: `Sweep remaining ${s.balance_noid} NOID directly to your cold recovery address ${s.payer_address}.`,
            })
          );
          actions.appendChild(btnCan);
        }
        row.appendChild(left);
        row.appendChild(actions);
        subBox.appendChild(row);
      }
    }
  }

  function renderMcpSnippet() {
    if (!currentState || !currentState.mcpSnippets) return;
    const snip = currentState.mcpSnippets[activeMcpClient];
    if (!snip) return;
    $("mcp-file-hint").textContent = `FILE: ${snip.fileHint}`;
    $("mcp-json-box").textContent = snip.json;
    const installBtn = $("btn-install-mcp");
    if (activeMcpClient === "claudeDesktop") {
      installBtn.disabled = false;
      installBtn.textContent = "Install to Claude";
    } else if (activeMcpClient === "cursor") {
      installBtn.disabled = false;
      installBtn.textContent = "Install to Cursor";
    } else {
      installBtn.disabled = true;
      installBtn.textContent = "Use Copy JSON →";
    }
  }

  function updateNodeLabel(state) {
    const dot = $("node-dot");
    dot.className = "dot";
    if (!state.hasVault) {
      if (state.nodeOnline && state.nodeTip) {
        dot.classList.add("ok");
        $("node-label").textContent =
          uiMode === "pro" ? `LIVE · #${Number(state.nodeTip).toLocaleString()}` : "ONLINE";
      } else {
        dot.classList.add("warn");
        const suffix = (state.settings.rpcUrls || []).length === 2 ? "DUAL HTTPS" : "LOCAL NODE";
        $("node-label").textContent = uiMode === "pro" ? `OFFLINE (${suffix})` : "OFFLINE";
      }
      return;
    }
    if (state.nodeOnline) {
      dot.classList.add("ok");
      $("node-label").textContent =
        uiMode === "pro" ? `LIVE · #${Number(state.status.current_tip).toLocaleString()}` : "ONLINE";
    } else {
      dot.classList.add("warn");
      $("node-label").textContent = "OFFLINE";
    }
  }

  function renderBackupStatus(state) {
    const st = state.status || {};
    const badgeEl = $("badge-backup");
    const chipEl = $("badge-backup-chip");
    const timeEl = $("badge-backup-time");
    const seqEl = $("badge-backup-seq");

    const healthy = Boolean(state.backupHealthy && state.backupExists && !st.backup_error);
    if (!state.backupExists || !state.backupHealthy || st.backup_error) {
      badgeEl.textContent = "Backup needed";
      badgeEl.className = "t-med c-due";
      chipEl.textContent = "CHECK";
      chipEl.className = "chip chip-due";
      timeEl.textContent = st.backup_error ? "Last refresh failed" : "Export or sync backup";
      badgeEl.title = "";
    } else if (st.backup_stale) {
      badgeEl.textContent = "Backup updating…";
      badgeEl.className = "t-med c-due";
      chipEl.textContent = "SYNC";
      chipEl.className = "chip chip-due";
      timeEl.textContent = state.lastBackupAt ? `Last: ${formatRelativeTime(state.lastBackupAt)}` : "Updating";
      badgeEl.title = "";
    } else if (state.offDeviceBackupCurrent) {
      badgeEl.textContent = "Off-device backup ✓";
      badgeEl.className = "t-med c-safe";
      chipEl.textContent = "OK";
      chipEl.className = "chip chip-safe";
      timeEl.textContent = state.lastExportedAt ? `Exported ${formatRelativeTime(state.lastExportedAt)}` : "Export verified";
      badgeEl.title = "An off-device encrypted copy matching the current backup sequence has been exported.";
    } else if (healthy) {
      badgeEl.textContent = "Local backup ✓ · Export copy";
      badgeEl.className = "t-med c-due";
      chipEl.textContent = "LOCAL";
      chipEl.className = "chip chip-due";
      timeEl.textContent = state.lastBackupAt
        ? `Disk ${formatRelativeTime(state.lastBackupAt)} · export off-device`
        : "Export off-device copy after spends";
      badgeEl.title =
        "Local auto-backup is updated on disk next to its key. Export an off-device copy after spends so a lost disk can recover the current vault.";
    }
    seqEl.textContent = uiMode === "pro" && state.backupExists ? `.no1dbackup #${st.backup_seq || 1}` : "";
  }

  function renderStrandedWarning(state) {
    const box = $("stranded-warning");
    const strandedNum = Number(state.strandedPastBalanceNoid || 0);
    if (!Number.isFinite(strandedNum) || strandedNum <= 0) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    const st = state.status || {};
    const unlockEta = st.blocks_until_recover != null ? formatBlocksHuman(st.blocks_until_recover) : st.approx_time_to_recover || "unlock";
    $("stranded-amount-chip").textContent = `${formatNoidDisplay(state.strandedPastBalanceNoid)} NOID`;
    $("stranded-warning-desc").textContent =
      `${formatNoidDisplay(state.strandedPastBalanceNoid)} NOID is held at an older deposit address. It cannot be spent by the agent right now and stays recoverable when cold recovery unlocks (${unlockEta}).`;

    const detailBox = $("stranded-roots-detail");
    clearEl(detailBox);
    const roots = Array.isArray(state.strandedRoots) ? state.strandedRoots : [];
    if (roots.length > 0 && uiMode === "pro") {
      for (const r of roots) {
        const row = el("div", "stranded-root-row mt-2");
        const addr = r.root_address || r.address || String(r);
        const amt =
          r.balance_noid != null
            ? `${formatNoidDisplay(r.balance_noid)} NOID`
            : r.balance_micronoid != null
            ? `${formatMicroToNoidDisplay(String(r.balance_micronoid))} NOID`
            : "";
        row.appendChild(el("span", null, addr));
        if (amt) row.appendChild(el("span", "c-due", amt));
        detailBox.appendChild(row);
      }
    }
  }

  function renderMaxRiskAndBudget(state) {
    const st = state.status || {};
    $("dash-rem-budget").textContent = `${st.remaining_budget_noid} / ${st.period_budget_noid}`;

    const remainingBudgetNoid = Number(st.remaining_budget_micronoid || 0) / 1_000_000;
    const budgetNoid = Number(st.period_budget_micronoid || 0) / 1_000_000;
    const balanceNoid = Number(st.balance_micronoid || 0) / 1_000_000;
    const reserveNoid = Number(st.reserve_floor_micronoid || 0) / 1_000_000;
    const periodBlocks = Number(st.period_blocks || 0);
    const currentTip = Number(st.current_tip || 0);
    const nextReset = Number(st.next_reset_height ?? 0);
    const recoverAt = Number(st.recover_at ?? 0);

    const riskPill = $("dash-max-risk-pill");
    const riskNote = $("dash-max-risk-note");
    const resetInfo = $("dash-reset-info");

    let fillPct =
      st.period_budget_micronoid > 0
        ? Math.max(0, Math.min(100, Math.round((st.remaining_budget_micronoid / st.period_budget_micronoid) * 100)))
        : 0;

    if (st.closed || (recoverAt > 0 && currentTip >= recoverAt)) {
      riskPill.className = "chip chip-safe";
      riskPill.textContent = "MAX RISK: 0 NOID";
      resetInfo.textContent = st.closed ? "Vault closed" : "Vault expired";
      riskNote.textContent = "Vault expired — hot key can no longer spend (cold recovery active).";
    } else if (balanceNoid <= reserveNoid) {
      riskPill.className = "chip chip-safe";
      riskPill.textContent = "MAX RISK: 0 NOID";
      resetInfo.textContent = "Reserve floor reached";
      riskNote.textContent = "Balance is at or below reserve floor — hot key cannot spend.";
    } else {
      const idleResetActive =
        currentTip > 0 && nextReset > 0 && currentTip >= nextReset && periodBlocks > 0;
      let effectiveRem;
      let resetsRemaining;
      let resetBlocksDisplay = st.blocks_until_reset;
      if (idleResetActive) {
        effectiveRem = budgetNoid;
        const nextBoundary = currentTip + periodBlocks;
        resetsRemaining =
          recoverAt > 0 && nextBoundary < recoverAt
            ? 1 + Math.floor((recoverAt - 1 - nextBoundary) / periodBlocks)
            : 0;
        resetBlocksDisplay = periodBlocks;
        fillPct = budgetNoid > 0 ? 100 : 0;
      } else {
        effectiveRem = remainingBudgetNoid;
        resetsRemaining =
          periodBlocks > 0 && recoverAt > 0 && nextReset > 0 && nextReset < recoverAt
            ? 1 + Math.floor((recoverAt - 1 - nextReset) / periodBlocks)
            : 0;
      }
      const isSingle = resetsRemaining === 0;
      const totalCeiling = effectiveRem + resetsRemaining * budgetNoid;
      const effectiveRisk = Math.min(Math.max(0, balanceNoid - reserveNoid), totalCeiling);

      if (isSingle) {
        riskPill.className = "chip chip-safe";
        riskPill.textContent = `MAX RISK: ${formatNoidNumber(effectiveRisk)} NOID`;
        resetInfo.textContent = "Single window · No resets";
        riskNote.textContent =
          balanceNoid - reserveNoid < totalCeiling
            ? `Cap ${formatNoidNumber(totalCeiling)} NOID · 0 resets`
            : "No resets left";
      } else {
        const cadHuman = formatBlocksHuman(periodBlocks);
        const resetWord = resetsRemaining === 1 ? "reset" : "resets";
        riskPill.className = "chip chip-due";
        riskPill.textContent = `MAX RISK: ${formatNoidNumber(budgetNoid)}/${cadHuman}`;
        const resetEta = resetBlocksDisplay != null ? formatBlocksHuman(resetBlocksDisplay) : st.approx_time_to_reset || "";
        resetInfo.textContent =
          uiMode === "pro" && resetBlocksDisplay > 0
            ? `Resets in ${resetEta} (${Number(resetBlocksDisplay).toLocaleString()} blk) · ${resetsRemaining} ${resetWord} left`
            : `Resets in ${resetEta} · ${resetsRemaining} ${resetWord} left`;
        riskNote.textContent = `Up to ${formatNoidNumber(effectiveRisk)} NOID total (${resetsRemaining} ${resetWord} left)`;
      }
    }

    const fill = $("budget-fill");
    fill.className = st.frozen ? "budget-progress frozen" : "budget-progress";
    fill.value = fillPct;
  }

  function renderRecoveryMeta(state) {
    const st = state.status || {};
    const blocksLeft = Number(st.blocks_until_recover);
    const target = $("dash-recover-eta");
    if (!Number.isFinite(blocksLeft) || blocksLeft <= 0) {
      target.textContent = "Cold recovery unlocked";
      return;
    }
    const human = formatBlocksHuman(blocksLeft);
    target.textContent =
      uiMode === "pro" && st.recover_at
        ? `Unlocks in ${human} (#${Number(st.recover_at).toLocaleString()})`
        : `Unlocks in ${human}`;
  }

  function renderFinality(state) {
    const st = state.status || {};
    const finBox = $("finality-box");
    const targetBlocks = Number(state.finalityTarget || (st.pending_tx && st.pending_tx.finality_required) || 18);
    const confRaw =
      state.pendingConfirmations != null && st.pending_tx
        ? Number(state.pendingConfirmations)
        : st.pending_tx
        ? Number(st.pending_tx.confirmations || 0)
        : 0;

    if (st.pending_tx || Number(state.pendingConfirmations || 0) > 0) {
      finBox.classList.remove("hidden");
      const conf = Math.max(0, Math.min(confRaw, targetBlocks));
      const remaining = Math.max(0, targetBlocks - conf);
      const eta = remaining === 0 ? "Finalized" : `${formatBlocksHuman(remaining)} left`;
      const isRecover = st.pending_tx && st.pending_tx.kind === "recover";
      const amtText = st.pending_tx && st.pending_tx.amount_noid ? ` ${formatNoidDisplay(st.pending_tx.amount_noid)} NOID` : "";
      $("finality-title").textContent = isRecover
        ? "COLD RECOVERY FINALIZING ON PARANO1D L1"
        : `FINALIZING${amtText} PAYMENT ON PARANO1D L1`;
      $("finality-count").textContent = `${conf} / ${targetBlocks} blocks · ${eta}`;
      $("finality-bar").max = targetBlocks;
      $("finality-bar").value = conf;
    } else {
      finBox.classList.add("hidden");
    }
  }

  function renderDashboard(state) {
    currentState = state;
    const liveTip = liveTipFromState(state);
    if (liveTip > 0) {
      lastKnownLiveTip = liveTip;
    }
    renderApprovals(state.pendingApprovals || []);
    updateNodeLabel(state);

    if (!state.hasVault) {
      creatingNewVault = false;
      if (!rpcFieldInitialized && state.settings && Array.isArray(state.settings.rpcUrls) && state.settings.rpcUrls.length > 0) {
        $("f-rpc").value = state.settings.rpcUrls.join(", ");
        rpcFieldInitialized = true;
      }
      syncWizardLiveTip(state, liveTip);
      $("view-setup").classList.remove("hidden");
      $("view-dashboard").classList.add("hidden");
      $("main-nav").classList.add("hidden");
      $("nav-sep").classList.add("hidden");
      $("ui-mode-toggle").classList.add("hidden");
      $("vault-select").classList.add("hidden");
      $("btn-new-shard").classList.add("hidden");
      $("btn-cancel-new").classList.add("hidden");
      return;
    }

    if (creatingNewVault) {
      syncWizardLiveTip(state, liveTip);
      $("view-setup").classList.remove("hidden");
      $("view-dashboard").classList.add("hidden");
      $("btn-cancel-new").classList.remove("hidden");
    } else {
      $("view-setup").classList.add("hidden");
      $("view-dashboard").classList.remove("hidden");
    }
    $("main-nav").classList.remove("hidden");
    $("nav-sep").classList.remove("hidden");
    $("ui-mode-toggle").classList.remove("hidden");
    $("btn-new-shard").classList.remove("hidden");

    const sel = $("vault-select");
    clearEl(sel);
    for (const id of state.vaultIds) {
      const opt = el("option", null, id);
      opt.value = id;
      if (id === state.activeVaultId) opt.selected = true;
      sel.appendChild(opt);
    }
    sel.classList.toggle("hidden", state.vaultIds.length < 2);

    const st = state.status;
    // Multi-shard Auto-Routing Fleet Bar (Pro only via CSS)
    const fleetBar = $("fleet-bar");
    if (state.shardPool && state.shardPool.total_shards > 1) {
      fleetBar.classList.remove("hidden");
      $("fleet-summary").textContent =
        `AUTO-SHARD FLEET · ${state.shardPool.total_shards} SHARDS · ${state.shardPool.ready_shards} READY · ${state.shardPool.busy_shards} CONFIRMING · ${state.shardPool.total_balance_noid} NOID TOTAL`;
    } else {
      fleetBar.classList.add("hidden");
    }

    // MCP Session Armed status
    const armedChip = $("mcp-armed-chip");
    const wipedBanner = $("hot-wiped-banner");
    if (state.hotSessionArmed) {
      armedChip.className = "chip chip-ai";
      armedChip.textContent = "MCP ARMED · 12 TOOLS";
      armedChip.title = "MCP host signing armed";
      wipedBanner.classList.add("hidden");
    } else {
      armedChip.className = "chip chip-alarm";
      armedChip.textContent = "HOT KEY WIPED";
      armedChip.title = "Hot signing key wiped — deploy replacement shard to re-arm";
      wipedBanner.classList.remove("hidden");
    }

    $("dash-vault-name").textContent = st.label || st.vault_id;
    $("dash-balance").textContent = st.balance_noid;
    $("badge-reserve").textContent = st.reserve_floor_noid;

    const statusBadge = $("badge-status");
    clearEl(statusBadge);
    statusBadge.className = "chip";
    const sDot = el("span", "dot");
    let sText = "L1 GUARDED";
    if (st.closed) {
      statusBadge.classList.add("chip-alarm");
      sDot.classList.add("danger");
      sText = "CLOSED";
    } else if (st.frozen) {
      statusBadge.classList.add("chip-alarm");
      sDot.classList.add("danger");
      sText = st.policy && st.policy.last_tripwire_reason ? "TRIPWIRE FROZEN" : "FROZEN";
    } else if (st.busy) {
      statusBadge.classList.add("chip-due");
      sDot.classList.add("warn");
      sText = "FINALIZING";
    } else {
      statusBadge.classList.add("chip-safe");
      sDot.classList.add("ok");
    }
    statusBadge.appendChild(sDot);
    statusBadge.appendChild(el("span", null, sText));

    const freezeBtn = $("btn-freeze");
    freezeBtn.textContent = st.frozen ? "Resume Agent" : "Freeze Agent";
    freezeBtn.className = st.frozen ? "btn-amber" : "btn-danger";
    freezeBtn.disabled = Boolean(st.closed);

    renderStrandedWarning(state);
    renderBackupStatus(state);
    renderMaxRiskAndBudget(state);
    renderRecoveryMeta(state);
    renderFinality(state);

    const activeEl = document.activeElement;
    const editingPolicy =
      policyDirty ||
      activeEl === $("p-max-single") ||
      activeEl === $("p-threshold") ||
      activeEl === $("p-allowlist") ||
      activeEl === $("p-require-al") ||
      activeEl === $("p-auto-freeze") ||
      activeEl === $("p-allow-multi-utxo");
    if (!editingPolicy) {
      const pol = st.policy || {};
      $("p-max-single").value = pol.max_single_pay_noid || "";
      $("p-threshold").value = pol.approval_threshold_noid || "";
      $("p-allowlist").value = (pol.recipient_allowlist || []).join(", ");
      $("p-require-al").checked = Boolean(pol.require_allowlist);
      $("p-auto-freeze").checked = pol.auto_freeze_on_violation !== false;
      $("p-allow-multi-utxo").checked = Boolean(pol.allow_multi_utxo);
    }

    const editingAlerts =
      alertsDirty ||
      activeEl === $("a-enabled") ||
      activeEl === $("a-token") ||
      activeEl === $("a-chatid") ||
      activeEl === $("a-webhook") ||
      activeEl === $("a-blocked") ||
      activeEl === $("a-spends");
    if (!editingAlerts && state.alerts) {
      $("a-enabled").checked = Boolean(state.alerts.enabled);
      $("a-chatid").value = state.alerts.telegramChatId || "";
      $("a-webhook").value = "";
      $("a-webhook").placeholder = state.alerts.hasWebhookUrl
        ? `Saved (${state.alerts.webhookHost || "webhook"}) — leave blank to keep`
        : "https://hooks.slack.com/... or Discord";
      $("a-blocked").checked = state.alerts.notifyOnBlocked !== false;
      $("a-spends").checked = state.alerts.notifyOnSpend !== false;
      $("a-token-hint").textContent = state.alerts.hasTelegramBotToken
        ? "Saved securely (leave blank to keep)"
        : "Stored 0600 · Never echoed";
    }

    renderBunkers(state.bunkers || []);
    renderContracts(state.contracts || { escrows: [], subscriptions: [] });
    renderActivity(state.receipts, state.auditEvents);
    renderMcpSnippet();
  }

  async function refresh(vaultId) {
    if (refreshInFlight && !vaultId) return;
    refreshInFlight = true;
    try {
      const state = await api.getState(vaultId || (currentState && currentState.activeVaultId));
      renderDashboard(state);
    } catch (e) {
      showToast(e.message || "Failed to refresh vault", "alarm");
    } finally {
      refreshInFlight = false;
    }
  }

  function closeModal(target) {
    if (!target) return;
    target.querySelectorAll('input[type="password"]').forEach((inp) => {
      inp.value = "";
    });
    if (target.id === "modal-cold-sign") {
      pendingColdAction = null;
    }
    target.classList.add("hidden");
  }

  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => closeModal($(btn.dataset.close)));
  });

  document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
    let downOnBackdrop = false;
    backdrop.addEventListener("mousedown", (ev) => {
      downOnBackdrop = ev.target === backdrop;
    });
    backdrop.addEventListener("click", (ev) => {
      if (downOnBackdrop && ev.target === backdrop) closeModal(backdrop);
      downOnBackdrop = false;
    });
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      document.querySelectorAll(".modal-backdrop:not(.hidden)").forEach((m) => closeModal(m));
    }
  });

  $("btn-dismiss-alert").addEventListener("click", () => {
    $("status-alert-banner").classList.add("hidden");
  });

  // Simple | Pro mode toggle
  $("ui-mode-toggle").querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyUiMode(btn.dataset.mode, true));
  });

  $("btn-open-alerts-simple").addEventListener("click", () => {
    applyUiMode("pro", true);
    switchView("alerts");
  });

  // Top nav tab switcher
  $("main-nav").querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.tab));
  });

  // 3-step onboarding navigation
  $("btn-step-next").addEventListener("click", () => {
    if (validateStep1()) setOnboardingStep(2);
  });
  $("btn-step-back").addEventListener("click", () => setOnboardingStep(1));
  $("btn-step-next-2").addEventListener("click", () => {
    if (validateStep1() && validateStep2()) setOnboardingStep(3);
  });
  $("btn-step-back-3").addEventListener("click", () => setOnboardingStep(2));

  $("step-chip-1").addEventListener("click", () => setOnboardingStep(1));
  $("step-chip-2").addEventListener("click", () => {
    if (validateStep1()) setOnboardingStep(2);
  });
  $("step-chip-3").addEventListener("click", () => {
    if (validateStep1() && validateStep2()) setOnboardingStep(3);
  });

  function applyPreset(presetKey) {
    const p = PRESETS[presetKey];
    if (!p) return;
    selectedPresetKey = presetKey;
    $("preset-grid").querySelectorAll(".preset-btn").forEach((b) => {
      b.classList.toggle("selected", b.dataset.preset === presetKey);
    });
    $("custom-budget-fields").classList.toggle("hidden", presetKey !== "custom");

    if (presetKey !== "custom") {
      $("f-label").value = p.label;
      $("f-budget").value = p.budget;
      $("f-reserve").value = p.reserve;
      $("f-lifetime-days").value = String(p.days);
      $("lifetime-chips").querySelectorAll(".quick-chip").forEach((c) => {
        c.classList.toggle("active", Number(c.dataset.days) === p.days);
      });
      cadenceMode = p.cadenceMode;
      selectedPeriodBlocks = p.period;
      $("custom-cadence-row").classList.add("hidden");
      $("cadence-group").querySelectorAll(".seg-btn").forEach((c) => {
        c.classList.toggle(
          "active",
          cadenceMode === "single" ? c.dataset.blocks === "single" : Number(c.dataset.blocks) === p.period
        );
      });
      syncLifetimeConstraints();
      updateSetupSpecPreview(true);
    } else {
      syncLifetimeConstraints();
      updateSetupSpecPreview(false);
    }
  }

  $("preset-grid").querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      wizardUserEdited = true;
      recoverAtUserEdited = false;
      applyPreset(btn.dataset.preset);
    });
  });

  $("cadence-group").querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      wizardUserEdited = true;
      $("cadence-group").querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const val = btn.dataset.blocks;
      if (val === "single") {
        cadenceMode = "single";
        $("custom-cadence-row").classList.add("hidden");
      } else if (val === "custom") {
        cadenceMode = "custom";
        $("custom-cadence-row").classList.remove("hidden");
        selectedPeriodBlocks = resolveCustomCadenceBlocks();
      } else {
        cadenceMode = "fixed";
        $("custom-cadence-row").classList.add("hidden");
        selectedPeriodBlocks = Number(val) || BLOCKS_PER_DAY;
      }
      syncLifetimeConstraints();
      updateSetupSpecPreview(false);
    });
  });

  $("f-cadence-val").addEventListener("input", () => {
    wizardUserEdited = true;
    updateSetupSpecPreview(false);
  });
  $("f-cadence-unit").addEventListener("change", () => {
    wizardUserEdited = true;
    updateSetupSpecPreview(false);
  });

  $("lifetime-chips").querySelectorAll(".quick-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.disabled) return;
      wizardUserEdited = true;
      recoverAtUserEdited = false;
      $("lifetime-chips").querySelectorAll(".quick-chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("f-lifetime-days").value = btn.dataset.days;
      updateSetupSpecPreview(true);
    });
  });
  $("f-lifetime-days").addEventListener("input", () => {
    wizardUserEdited = true;
    recoverAtUserEdited = false;
    if (cadenceMode === "single" && Number($("f-lifetime-days").value) > 90) {
      $("f-lifetime-days").value = "90";
      showToast("Single-window vaults support up to 90 days. Choose Recurring Period for longer lifespans.", "warn");
    }
    $("lifetime-chips").querySelectorAll(".quick-chip").forEach((b) => {
      b.classList.toggle("active", b.dataset.days === $("f-lifetime-days").value);
    });
    updateSetupSpecPreview(true);
  });
  $("f-start-height").addEventListener("input", () => {
    startHeightDirty = true;
    wizardUserEdited = true;
    updateSetupSpecPreview(!recoverAtUserEdited);
  });
  ["f-budget", "f-reserve"].forEach((id) => {
    $(id).addEventListener("input", () => {
      wizardUserEdited = true;
      updateSetupSpecPreview(false);
    });
  });
  $("f-recover-at").addEventListener("input", () => {
    wizardUserEdited = true;
    recoverAtUserEdited = true;
    updateSetupSpecPreview(false);
  });

  $("custody-mode-tabs").querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      custodyMode = btn.dataset.mode;
      $("custody-mode-tabs").querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("wrap-rec-pass").classList.toggle("hidden", custodyMode !== "generate");
      $("wrap-rec-addr").classList.toggle("hidden", custodyMode !== "external");
    });
  });

  $("create-vault-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const step = currentOnboardingStep();
    if (step === 1) {
      if (validateStep1()) setOnboardingStep(2);
      return;
    }
    if (step === 2) {
      if (validateStep1() && validateStep2()) setOnboardingStep(3);
      return;
    }
    if (!validateStep1()) {
      setOnboardingStep(1);
      return;
    }
    if (!validateStep2()) {
      setOnboardingStep(2);
      return;
    }
    const recPass = $("f-rec-pass").value;
    const recAddr = $("f-rec-addr").value.trim();
    const periodBlocks = computeEffectivePeriodBlocks();
    const startHeightSubmit = Number($("f-start-height").value);
    const recoverAtSubmit = Number($("f-recover-at").value);
    const submitLiveTip = currentKnownLiveTip();
    if (submitLiveTip > 0 && recoverAtSubmit <= submitLiveTip) {
      showToast(
        `Recovery height (${recoverAtSubmit}) is at or below the current block height (${submitLiveTip}). Wait for node sync or increase the vault lifespan.`,
        "alarm"
      );
      setOnboardingStep(1);
      return;
    }
    const btn = $("btn-create-submit");
    btn.disabled = true;
    btn.textContent = "Verifying L1 Opening & Sealing Backup…";
    try {
      const rpcs = $("f-rpc")
        .value.split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (rpcs.length > 0) {
        await api.saveSettings({
          rpcUrls: rpcs,
          activeVaultId: currentState ? currentState.activeVaultId : null,
        });
      }
      const res = await api.createVault({
        label: $("f-label").value.trim(),
        budgetNoid: $("f-budget").value.trim(),
        reserveNoid: $("f-reserve").value.trim(),
        startHeight: startHeightSubmit,
        periodBlocks,
        recoverAt: recoverAtSubmit,
        ...(submitLiveTip > 0 ? { currentTip: submitLiveTip } : {}),
        ...(custodyMode === "external" ? { recoveryKey: recAddr } : { recoveryPassphrase: recPass }),
        backupPassphrase: null,
        enableMcpSigning: true,
      });
      $("f-rec-pass").value = "";
      $("f-rec-addr").value = "";
      creatingNewVault = false;
      policyDirty = false;
      startHeightDirty = false;
      wizardUserEdited = false;
      hasSyncedLiveTipInSetup = false;
      setOnboardingStep(1);
      await refresh(res.vaultId);
      switchView("overview");
      openDepositModal();
      showToast("Vault created & .no1dbackup verified.");
    } catch (e) {
      showToast(e.message || "Vault creation failed", "alarm");
    } finally {
      btn.disabled = false;
      btn.textContent = "Create Vault";
    }
  });

  function openDepositModal() {
    if (!currentState || !currentState.status) return;
    const addr = currentState.status.current_root_address;
    $("deposit-addr").textContent = addr;
    renderQrInto($("deposit-qr"), addr);
    $("modal-deposit").classList.remove("hidden");
  }

  $("btn-deposit").addEventListener("click", openDepositModal);
  $("btn-copy-deposit").addEventListener("click", async () => {
    if (!currentState || !currentState.status) return;
    await api.copyText(currentState.status.current_root_address);
    showToast("Deposit address copied.");
  });
  $("btn-copy-swap-addr").addEventListener("click", async () => {
    if (!currentState || !currentState.status) return;
    await api.copyText(currentState.status.current_root_address);
    showToast("Vault address copied — paste as NOID destination in No1d Swap.");
  });
  $("btn-print-sheet").addEventListener("click", async () => {
    if (!currentState || !currentState.activeVaultId) return;
    try {
      await api.openRecoverySheet(currentState.activeVaultId);
    } catch (e) {
      showToast(e.message || "Failed to open Cold Recovery Sheet", "alarm");
    }
  });

  function bindEnter(inputId, btnId) {
    $(inputId).addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        $(btnId).click();
      }
    });
  }

  // Node / RPC Settings Modal
  $("btn-node-pill").addEventListener("click", () => {
    const urls = (currentState && currentState.settings && currentState.settings.rpcUrls) || [];
    $("n-rpc1").value = urls[0] || "http://127.0.0.1:9601";
    $("n-rpc2").value = urls[1] || "";
    $("modal-node").classList.remove("hidden");
  });
  $("btn-rpc-preset-local").addEventListener("click", () => {
    $("n-rpc1").value = "http://127.0.0.1:9601";
    $("n-rpc2").value = "";
  });
  $("btn-rpc-preset-public").addEventListener("click", () => {
    $("n-rpc1").value = "https://rpc1.no1dwallet.tech";
    $("n-rpc2").value = "https://rpc2.no1dwallet.tech";
  });
  async function applySetupRpcPreset(urls) {
    $("f-rpc").value = urls.join(", ");
    rpcFieldInitialized = true;
    startHeightDirty = false;
    hasSyncedLiveTipInSetup = false;
    try {
      await api.saveSettings({
        rpcUrls: urls,
        activeVaultId: currentState ? currentState.activeVaultId : null,
      });
      await refresh();
      showToast(
        currentState && currentState.nodeOnline
          ? `Connected · live tip #${Number(currentState.nodeTip || (currentState.status && currentState.status.current_tip) || 0).toLocaleString()}`
          : "RPC preset saved."
      );
    } catch (e) {
      showToast(e.message || "Failed to save RPC preset", "alarm");
    }
  }
  $("btn-setup-rpc-local").addEventListener("click", () => applySetupRpcPreset(["http://127.0.0.1:9601"]));
  $("btn-setup-rpc-public").addEventListener("click", () =>
    applySetupRpcPreset(["https://rpc1.no1dwallet.tech", "https://rpc2.no1dwallet.tech"])
  );
  $("btn-save-node").addEventListener("click", async () => {
    const rpcUrls = [$("n-rpc1").value.trim(), $("n-rpc2").value.trim()].filter(Boolean);
    const btn = $("btn-save-node");
    btn.disabled = true;
    try {
      await api.saveSettings({
        rpcUrls,
        activeVaultId: currentState ? currentState.activeVaultId : null,
      });
      if (rpcUrls.length > 0) {
        $("f-rpc").value = rpcUrls.join(", ");
        rpcFieldInitialized = true;
      }
      startHeightDirty = false;
      hasSyncedLiveTipInSetup = false;
      closeModal($("modal-node"));
      showToast("Parano1d RPC endpoints saved.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Invalid RPC endpoints", "alarm");
    } finally {
      btn.disabled = false;
    }
  });
  bindEnter("n-rpc1", "btn-save-node");
  bindEnter("n-rpc2", "btn-save-node");
  bindEnter("cold-sign-pass", "btn-exec-cold-sign");
  bindEnter("r-pass", "btn-exec-recover");
  bindEnter("exp-pass", "btn-export-backup");
  bindEnter("res-pass", "btn-restore-backup");
  bindEnter("b-bak-pass", "btn-create-bunker");

  // Transient Cold Sign Modal (Escrow Refund / Sub Cancel / Bunker Unlock)
  $("btn-exec-cold-sign").addEventListener("click", async () => {
    if (!pendingColdAction || !currentState) return;
    const pass = $("cold-sign-pass").value;
    $("cold-sign-pass").value = "";
    if (!pass) {
      showToast("Enter your cold recovery passphrase.", "warn");
      return;
    }
    const btn = $("btn-exec-cold-sign");
    btn.disabled = true;
    try {
      if (pendingColdAction.type === "escrow") {
        await api.executeEscrowColdRefund(currentState.activeVaultId, pendingColdAction.id, pass);
        showToast("Escrow cold refund broadcast to Parano1d L1.");
      } else if (pendingColdAction.type === "sub") {
        await api.executeSubscriptionColdCancel(currentState.activeVaultId, pendingColdAction.id, pass);
        showToast("Subscription cold cancel broadcast to Parano1d L1.");
      } else if (pendingColdAction.type === "bunker") {
        await api.executeBunkerUnlock(pendingColdAction.id, currentState.activeVaultId, pass);
        showToast("Paranoid Bunker unlock broadcast to Parano1d L1.");
      }
      $("modal-cold-sign").classList.add("hidden");
      pendingColdAction = null;
      await refresh();
    } catch (e) {
      showToast(e.message || "Cold L1 settlement failed", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  // Live Guardrail Simulator (Pro)
  $("btn-sim-attack").addEventListener("click", async () => {
    if (!currentState) return;
    const btn = $("btn-sim-attack");
    btn.disabled = true;
    try {
      const rep = await api.simulateAttack(currentState.activeVaultId, false);
      showToast(`BLOCKED (${rep.block_code}): ${formatNoidDisplay(rep.attempted_noid)} NOID drain stopped by L1 guardrail.`);
      await refresh();
    } catch (e) {
      showToast(e.message || "Guardrail simulation failed", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  // 1-Click MCP Auto-Installer (Claude Desktop & Cursor)
  $("btn-install-mcp").addEventListener("click", async () => {
    try {
      await api.installMcpClient(activeMcpClient);
      showToast(`Installed into ${activeMcpClient === "claudeDesktop" ? "Claude Desktop" : "Cursor"} (backup saved). Restart client to activate.`);
    } catch (e) {
      showToast(e.message || "Auto-install failed — use Copy Config JSON", "warn");
    }
  });

  // Honest Freeze / Resume
  $("btn-freeze").addEventListener("click", async () => {
    if (!currentState || !currentState.status) return;
    const btn = $("btn-freeze");
    btn.disabled = true;
    try {
      const nextFreeze = !currentState.status.frozen;
      const res = await api.setFreeze(currentState.activeVaultId, nextFreeze);
      if (res && (res.ok === false || (Array.isArray(res.errors) && res.errors.length > 0))) {
        const errMsg = Array.isArray(res.errors) && res.errors.length > 0
          ? res.errors.map((e) => (e && e.error ? e.error : String(e))).join("; ")
          : res.error || "Freeze call failed";
        showToast(`Freeze error: ${errMsg}`, "alarm");
        showStatusBanner(`Freeze error: ${errMsg}`, "alarm");
      } else if (nextFreeze) {
        const msg =
          "Agent frozen — new spends blocked and in-flight proving halted before broadcast (any tx already accepted by the network cannot be recalled).";
        showToast(msg, "warn");
        showStatusBanner(msg, "warn");
      } else {
        showToast("Agent spending resumed.");
        showStatusBanner("Agent spending resumed.", "safe");
      }
      await refresh();
    } catch (e) {
      const errMsg = e.message || "Failed to update freeze state";
      showToast(errMsg, "alarm");
      showStatusBanner(`Freeze error: ${errMsg}`, "alarm");
    } finally {
      btn.disabled = Boolean(currentState && currentState.status && currentState.status.closed);
    }
  });

  $("btn-recover").addEventListener("click", async () => {
    if (!currentState) return;
    const box = $("recover-preview");
    box.textContent = "Running Parano1d L1 dry-run preview…";
    $("r-pass").value = "";
    $("modal-recover").classList.remove("hidden");
    try {
      const rep = await api.previewRecovery(currentState.activeVaultId);
      if (rep.ok) {
        box.textContent = `Ready — Sweep ${rep.sweep_payout_noid} NOID (fee ${rep.fee_noid} NOID) → ${rep.recovery_key}`;
      } else {
        const eta = rep.blocks_remaining != null ? formatBlocksHuman(rep.blocks_remaining) : rep.approx_time_remaining;
        const blockNote = uiMode === "pro" && rep.blocks_remaining != null ? ` (${Number(rep.blocks_remaining).toLocaleString()} blocks)` : "";
        box.textContent = `Locked — unlocks in ${eta}${blockNote}. Use Freeze Agent to block new spends now.`;
      }
    } catch (e) {
      box.textContent = e.message || "Connect a Parano1d node to preview cold sweep.";
    }
  });

  $("btn-exec-recover").addEventListener("click", async () => {
    if (!currentState) return;
    const pass = $("r-pass").value;
    $("r-pass").value = "";
    if (!pass) {
      showToast("Enter your cold recovery passphrase.", "warn");
      $("r-pass").focus();
      return;
    }
    const btn = $("btn-exec-recover");
    btn.disabled = true;
    try {
      await api.executeRecovery(currentState.activeVaultId, pass);
      closeModal($("modal-recover"));
      showToast("Cold recovery sweep submitted.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Cold sweep failed", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  // MCP client tabs & copy
  $("mcp-client-tabs").querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("mcp-client-tabs").querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeMcpClient = btn.dataset.client;
      renderMcpSnippet();
    });
  });

  $("btn-copy-mcp").addEventListener("click", async () => {
    if (!currentState || !currentState.mcpSnippets) return;
    await api.copyText(currentState.mcpSnippets[activeMcpClient].json);
    showToast(`${currentState.mcpSnippets[activeMcpClient].name} MCP config copied.`);
  });

  $("btn-copy-doctor").addEventListener("click", async () => {
    if (!currentState || !currentState.mcpSnippets) return;
    await api.copyText(currentState.mcpSnippets.cliQuickTest);
    showToast("Doctor CLI command copied.");
  });

  $("btn-copy-headless").addEventListener("click", async () => {
    const rec = (currentState && currentState.status && currentState.status.recovery_key) || "<YOUR_COLD_O1_ADDRESS>";
    const rpcUrls = (currentState && currentState.settings && currentState.settings.rpcUrls) || [];
    const effective =
      rpcUrls.length > 0 ? rpcUrls : ["https://rpc1.no1dwallet.tech", "https://rpc2.no1dwallet.tech"];
    const rpcFlags = effective.map((u) => `--rpc ${u}`).join(" ");
    await api.copyText(`node mcp/setup.js --data-dir ~/.noid-agent --recovery-key ${rec} ${rpcFlags} --budget-noid 50 --reserve-noid 10`);
    showToast("Headless AI bootstrap command copied.");
  });

  // Mark Layer-2 Policy dirty on edit
  ["p-max-single", "p-threshold", "p-allowlist"].forEach((id) => {
    $(id).addEventListener("input", () => {
      policyDirty = true;
    });
  });
  ["p-require-al", "p-auto-freeze", "p-allow-multi-utxo"].forEach((id) => {
    $(id).addEventListener("change", () => {
      policyDirty = true;
    });
  });

  // Host policy save
  $("btn-save-policy").addEventListener("click", async () => {
    if (!currentState) return;
    const allowlist = $("p-allowlist")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const btn = $("btn-save-policy");
    btn.disabled = true;
    try {
      await api.updatePolicy(currentState.activeVaultId, {
        requireAllowlist: $("p-require-al").checked,
        autoFreezeOnViolation: $("p-auto-freeze").checked,
        allowMultiUtxo: $("p-allow-multi-utxo").checked,
        allowlist,
        maxSinglePayNoid: $("p-max-single").value.trim(),
        approvalThresholdNoid: $("p-threshold").value.trim(),
      });
      policyDirty = false;
      showToast("Spending rules saved.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Failed to save policy", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  // Escrows & Subscriptions
  $("esc-chips").querySelectorAll(".quick-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("esc-chips").querySelectorAll(".quick-chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("esc-days").value = btn.dataset.days;
      $("esc-hours").value = btn.dataset.hours;
      updateEscrowPreview();
    });
  });
  ["esc-days", "esc-hours"].forEach((id) => {
    $(id).addEventListener("input", () => {
      $("esc-chips").querySelectorAll(".quick-chip").forEach((b) => b.classList.remove("active"));
      updateEscrowPreview();
    });
  });

  $("btn-create-escrow").addEventListener("click", async () => {
    if (!currentState) return;
    const payeeAddress = $("esc-payee").value.trim();
    if (!payeeAddress) {
      showToast("Enter the vendor / counterparty Parano1d address.", "warn");
      $("esc-payee").focus();
      return;
    }
    const btn = $("btn-create-escrow");
    btn.disabled = true;
    try {
      const expiryBlocks = Math.min(259200, daysHoursToBlocks($("esc-days").value, $("esc-hours").value, 20, 90));
      const rep = await api.createEscrow({
        vaultId: currentState.activeVaultId,
        payeeAddress,
        expiryBlocks,
        memo: $("esc-memo").value.trim(),
      });
      $("esc-payee").value = "";
      $("esc-memo").value = "";
      await api.copyText(rep.root_address);
      showToast("L1 Escrow deployed — funding address copied.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Escrow deploy failed", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  $("sub-chips").querySelectorAll(".quick-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("sub-chips").querySelectorAll(".quick-chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("sub-days").value = btn.dataset.days;
      $("sub-hours").value = btn.dataset.hours;
      updateSubPreview();
    });
  });
  ["sub-days", "sub-hours", "sub-rate", "sub-cycles"].forEach((id) => {
    $(id).addEventListener("input", () => {
      if (id === "sub-days" || id === "sub-hours") {
        $("sub-chips").querySelectorAll(".quick-chip").forEach((b) => b.classList.remove("active"));
      }
      updateSubPreview();
    });
  });

  $("btn-create-sub").addEventListener("click", async () => {
    if (!currentState) return;
    const providerAddress = $("sub-provider").value.trim();
    if (!providerAddress) {
      showToast("Enter the provider Parano1d address.", "warn");
      $("sub-provider").focus();
      return;
    }
    const btn = $("btn-create-sub");
    btn.disabled = true;
    try {
      const periodBlocks = Math.min(259200, daysHoursToBlocks($("sub-days").value, $("sub-hours").value, 18, 90));
      const rep = await api.createSubscription({
        vaultId: currentState.activeVaultId,
        providerAddress,
        paymentNoid: $("sub-rate").value.trim(),
        periodBlocks,
        periods: Number($("sub-cycles").value),
        label: $("sub-label").value.trim(),
      });
      $("sub-provider").value = "";
      await api.copyText(rep.root_address);
      showToast("Consensus Subscription deployed — address copied.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Subscription deploy failed", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  // Mark Mobile Alerts dirty on edit
  ["a-token", "a-chatid", "a-webhook"].forEach((id) => {
    $(id).addEventListener("input", () => {
      alertsDirty = true;
    });
  });
  ["a-enabled", "a-blocked", "a-spends"].forEach((id) => {
    $(id).addEventListener("change", () => {
      alertsDirty = true;
    });
  });

  // Alerts
  $("btn-save-alerts").addEventListener("click", async () => {
    const token = $("a-token").value.trim();
    const webhookVal = $("a-webhook").value.trim();
    const btn = $("btn-save-alerts");
    btn.disabled = true;
    try {
      await api.saveAlerts({
        enabled: $("a-enabled").checked,
        telegramBotToken: token || undefined,
        telegramChatId: $("a-chatid").value.trim(),
        webhookUrl: webhookVal || undefined,
        notifyOnBlocked: $("a-blocked").checked,
        notifyOnSpend: $("a-spends").checked,
        notifyOnApproval: $("a-spends").checked,
      });
      $("a-token").value = "";
      $("a-webhook").value = "";
      alertsDirty = false;
      showToast("Mobile alert config saved (0600).");
      await refresh();
    } catch (e) {
      showToast(e.message || "Invalid alert config", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-test-alert").addEventListener("click", async () => {
    try {
      const res = await api.sendTestAlert();
      showToast(res.sent ? "Test alert delivered." : "Alerts disabled or missing bot/webhook config.", res.sent ? "safe" : "warn");
    } catch (e) {
      showToast(e.message || "Test alert failed", "alarm");
    }
  });

  // Master Panic & Paranoid Bunker modal
  $("bunker-chips").querySelectorAll(".quick-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("bunker-chips").querySelectorAll(".quick-chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("b-days").value = btn.dataset.days;
      $("b-hours").value = btn.dataset.hours;
      updateBunkerPreview();
    });
  });
  ["b-days", "b-hours"].forEach((id) => {
    $(id).addEventListener("input", () => {
      $("bunker-chips").querySelectorAll(".quick-chip").forEach((b) => b.classList.remove("active"));
      updateBunkerPreview();
    });
  });

  $("btn-paranoid").addEventListener("click", () => {
    if (currentState && currentState.status && currentState.status.recovery_key) {
      $("b-owner").value = currentState.status.recovery_key;
    }
    updateBunkerPreview();
    $("modal-paranoid").classList.remove("hidden");
  });

  // Honest Master Panic reporting
  $("btn-master-panic").addEventListener("click", async () => {
    const btn = $("btn-master-panic");
    btn.disabled = true;
    try {
      const res = await api.triggerMasterPanic();
      closeModal($("modal-paranoid"));
      const frozenCount = Array.isArray(res && res.frozenVaults) ? res.frozenVaults.length : 0;
      const failedCount = Array.isArray(res && res.failedVaults) ? res.failedVaults.length : 0;
      const totalCount =
        res && Number.isInteger(res.totalCount) ? res.totalCount : frozenCount + failedCount;
      const wiped = Number((res && res.wipedHotSessions) || 0);
      const errs = Array.isArray(res && res.errors) ? res.errors : [];

      if (errs.length > 0) {
        const failedText = errs
          .map((e) => (e && e.vaultId ? `${e.vaultId} (${e.error || "failed"})` : String(e)))
          .join(", ");
        const msg = `PARTIAL PANIC: ${frozenCount}/${totalCount} vaults frozen, ${wiped} hot session(s) wiped. Failed: ${failedText}`;
        showToast(msg, "alarm");
        showStatusBanner(msg, "alarm");
      } else {
        const msg = `Master Panic complete: ${frozenCount}/${totalCount} vaults frozen, ${wiped} hot session(s) wiped. Any already-broadcast tx cannot be recalled.`;
        showToast(msg, "warn");
        showStatusBanner(msg, "warn");
      }
      await refresh();
    } catch (e) {
      const msg = e.message || "Master panic failed";
      showToast(msg, "alarm");
      showStatusBanner(`Master Panic failed: ${msg}`, "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-create-bunker").addEventListener("click", async () => {
    const ownerAddress = $("b-owner").value.trim();
    if (!ownerAddress) {
      showToast("Enter your cold owner Parano1d address.", "warn");
      $("b-owner").focus();
      return;
    }
    const pass = $("b-bak-pass").value;
    if (pass.length < 8) {
      showToast("Bunker .no1dbackup passphrase must be at least 8 characters.", "warn");
      $("b-bak-pass").focus();
      return;
    }
    $("b-bak-pass").value = "";
    const btn = $("btn-create-bunker");
    btn.disabled = true;
    try {
      const tip = (currentState && currentState.status && currentState.status.current_tip) || 381330;
      const lockBlocks = daysHoursToBlocks($("b-days").value, $("b-hours").value, 20, 3650);
      const unlockHeight = tip + lockBlocks;
      const created = await api.createParanoidBunker({
        label: $("b-label").value.trim(),
        ownerAddress,
        unlockHeight,
        backupPassphrase: pass,
      });
      await api.copyText(created.root_address);
      closeModal($("modal-paranoid"));
      showToast("Paranoid Bunker deployed & verified — deposit address copied.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Bunker deploy failed", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  // Backup / Restore modal
  function openBackupModal() {
    const hasVault = Boolean(currentState && currentState.hasVault);
    $("backup-export-section").classList.toggle("hidden", !hasVault);
    $("exp-pass").value = "";
    $("res-pass").value = "";
    $("modal-backup").classList.remove("hidden");
  }
  $("btn-backup").addEventListener("click", openBackupModal);
  $("btn-open-restore").addEventListener("click", openBackupModal);

  $("btn-export-backup").addEventListener("click", async () => {
    if (!currentState || !currentState.hasVault) return;
    const pass = $("exp-pass").value;
    if (pass.length < 8) {
      showToast("Backup passphrase must be at least 8 characters.", "warn");
      $("exp-pass").focus();
      return;
    }
    $("exp-pass").value = "";
    const btn = $("btn-export-backup");
    btn.disabled = true;
    try {
      const res = await api.exportBackupDialog(currentState.activeVaultId, pass);
      if (!res.canceled) {
        closeModal($("modal-backup"));
        showToast("Encrypted .no1dbackup exported & verified.");
        await refresh();
      }
    } catch (e) {
      showToast(e.message || "Export failed", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-restore-backup").addEventListener("click", async () => {
    const id = $("res-id").value.trim();
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) {
      showToast("Restored Vault ID must be lowercase letters, numbers, '-' or '_'.", "warn");
      $("res-id").focus();
      return;
    }
    const pass = $("res-pass").value;
    if (!pass) {
      showToast("Enter the .no1dbackup passphrase.", "warn");
      $("res-pass").focus();
      return;
    }
    $("res-pass").value = "";
    const btn = $("btn-restore-backup");
    btn.disabled = true;
    try {
      const res = await api.restoreBackupDialog(id, pass);
      if (!res.canceled) {
        creatingNewVault = false;
        policyDirty = false;
        closeModal($("modal-backup"));
        showToast("Vault restored from .no1dbackup.");
        await refresh(id);
      }
    } catch (e) {
      showToast(e.message || "Restore failed", "alarm");
    } finally {
      btn.disabled = false;
    }
  });

  // Topbar vault switcher / new shard / refresh
  $("vault-select").addEventListener("change", async (ev) => {
    const nextId = ev.target.value;
    creatingNewVault = false;
    policyDirty = false;
    try {
      if (currentState && currentState.settings) {
        await api.saveSettings({
          rpcUrls: currentState.settings.rpcUrls || [],
          activeVaultId: nextId,
        });
      }
    } catch {
      // non-fatal
    }
    await refresh(nextId);
  });
  $("btn-new-shard").addEventListener("click", () => {
    creatingNewVault = true;
    startHeightDirty = false;
    recoverAtUserEdited = false;
    wizardUserEdited = false;
    hasSyncedLiveTipInSetup = false;
    $("f-rec-pass").value = "";
    $("f-rec-addr").value = "";
    const urls = (currentState && currentState.settings && currentState.settings.rpcUrls) || [];
    $("f-rpc").value = urls.length > 0 ? urls.join(", ") : "http://127.0.0.1:9601";
    const liveTip = liveTipFromState(currentState);
    if (liveTip > 0) {
      $("f-start-height").value = String(liveTip);
      hasSyncedLiveTipInSetup = true;
    }
    applyPreset("starter");
    setOnboardingStep(1);
    $("view-dashboard").classList.add("hidden");
    $("view-setup").classList.remove("hidden");
    $("btn-cancel-new").classList.remove("hidden");
  });
  $("btn-cancel-new").addEventListener("click", () => {
    creatingNewVault = false;
    $("view-setup").classList.add("hidden");
    $("view-dashboard").classList.remove("hidden");
  });
  $("btn-refresh").addEventListener("click", async () => {
    const btn = $("btn-refresh");
    btn.disabled = true;
    try {
      await refresh();
      if (currentState && currentState.hasVault) {
        showToast(
          currentState.nodeOnline
            ? uiMode === "pro"
              ? `Synced · tip #${Number(currentState.status.current_tip).toLocaleString()}`
              : "Synced with Parano1d network."
            : "Node offline — showing local vault state.",
          currentState.nodeOnline ? "safe" : "warn"
        );
      }
    } finally {
      btn.disabled = false;
    }
  });

  // Boot
  applyUiMode(uiMode, false);
  applyPreset("starter");
  updateEscrowPreview();
  updateSubPreview();
  refresh();
  setInterval(() => refresh(), 8000);
})();
