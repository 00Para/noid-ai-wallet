"use strict";
/**
 * NOID AI Wallet v1.0.0 — T1 Institutional Terminal Renderer.
 * Security invariants:
 * - Zero raw HTML injection sinks (100% createElement + textContent).
 * - Zero inline style mutations (native progress elements and CSS classes only).
 * - All privileged actions go strictly through `window.noidWallet` preload bridge.
 */

(function () {
  const api = window.noidWallet;
  let currentState = null;
  let activeMcpClient = "claudeDesktop";
  let custodyMode = "generate";
  let pendingColdAction = null;
  let selectedPeriodBlocks = 2880;
  let refreshInFlight = false;
  let creatingNewVault = false;
  let policyDirty = false;
  let alertsDirty = false;
  let rpcFieldInitialized = false;
  let startHeightDirty = false;
  const expandedProofKeys = new Set();

  const PRESETS = {
    starter: { label: "Starter Bot", budget: "10", period: 2880, reserve: "1" },
    active: { label: "OpenClaw Treasury", budget: "50", period: 2880, reserve: "10" },
    custom: { label: "Trading Desk Agent", budget: "250", period: 2880, reserve: "50" },
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const node = $("toast");
    node.textContent = msg;
    node.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => node.classList.add("hidden"), 3400);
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

  function formatBlocksApprox(blocks) {
    const b = Math.max(0, Number(blocks) || 0);
    const hrs = (b * 30) / 3600;
    if (hrs >= 24) {
      const days = Math.round((hrs / 24) * 10) / 10;
      return `${days}d`;
    }
    const h = Math.round(hrs * 10) / 10;
    return `${h}h`;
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

  function validateStep1() {
    const label = $("f-label").value.trim();
    if (!label) {
      showToast("Enter an Agent Label.");
      $("f-label").focus();
      return false;
    }
    const budgetRaw = $("f-budget").value.trim();
    if (!isPlainDecimalNoid(budgetRaw) || parseFloat(budgetRaw) <= 0) {
      showToast("Max Spend Per Period must be a positive NOID amount (up to 6 decimals).");
      $("f-budget").focus();
      return false;
    }
    const reserveRaw = $("f-reserve").value.trim();
    if (!isPlainDecimalNoid(reserveRaw) || parseFloat(reserveRaw) < 0.03) {
      showToast("Protected Reserve Floor must be at least 0.03 NOID so cold L1 recovery can always sweep.");
      $("f-reserve").focus();
      return false;
    }
    if (!$("custom-cadence-row").classList.contains("hidden")) {
      selectedPeriodBlocks = resolveCustomCadenceBlocks();
    }
    if (!Number.isInteger(selectedPeriodBlocks) || selectedPeriodBlocks < 18) {
      showToast("Reset Cadence must be at least 18 blocks (~9 minutes).");
      return false;
    }
    const startH = Number($("f-start-height").value);
    const recH = Number($("f-recover-at").value);
    if (!Number.isInteger(startH) || startH < 1) {
      showToast("Start Block Height must be a positive whole number.");
      return false;
    }
    if (!Number.isInteger(recH) || recH <= startH) {
      showToast("Cold Recovery Height must be strictly greater than Start Block Height.");
      return false;
    }
    return true;
  }

  function setOnboardingStep(step) {
    $("onboard-step-1").classList.toggle("hidden", step !== 1);
    $("onboard-step-2").classList.toggle("hidden", step !== 2);
    $("step-chip-1").classList.toggle("active", step === 1);
    $("step-chip-2").classList.toggle("active", step === 2);
  }

  function daysHoursToBlocks(daysRaw, hoursRaw, minBlocks = 20, maxDays = 3650) {
    const d = Math.max(0, Math.min(maxDays, Math.floor(Number(daysRaw) || 0)));
    const h = Math.max(0, Math.min(23, Math.floor(Number(hoursRaw) || 0)));
    const total = d * 2880 + h * 120;
    return Math.max(minBlocks, total);
  }

  function resolveCustomCadenceBlocks() {
    const val = Math.max(1, Math.floor(Number($("f-cadence-val").value) || 1));
    const unit = $("f-cadence-unit").value;
    if (unit === "days") return val * 2880;
    if (unit === "hours") return val * 120;
    return Math.max(18, val);
  }

  function updateSetupSpecPreview(syncLifetimeToRecover = false) {
    if (!$("custom-cadence-row").classList.contains("hidden")) {
      selectedPeriodBlocks = resolveCustomCadenceBlocks();
    }
    const budget = ($("f-budget").value || "0").trim();
    const reserve = ($("f-reserve").value || "0").trim();
    const startH = Number($("f-start-height").value) || 300000;
    const lifeDays = Math.max(1, Math.min(3650, Math.floor(Number($("f-lifetime-days").value) || 30)));
    if (syncLifetimeToRecover) {
      $("f-recover-at").value = String(startH + lifeDays * 2880);
    }
    const recH = Number($("f-recover-at").value) || startH + lifeDays * 2880;
    const recDelta = Math.max(0, recH - startH);
    const cadLabel = formatBlocksApprox(selectedPeriodBlocks);

    $("f-lifetime-hint").textContent = `${formatBlocksApprox(recDelta)} · +${recDelta.toLocaleString()} blk`;
    $("spec-cap").textContent = budget || "0";
    $("spec-reserve").textContent = reserve || "0";
    $("spec-cadence").textContent = cadLabel;
    $("spec-recover").textContent = `Block ${recH.toLocaleString()} (~${formatBlocksApprox(recDelta)})`;
    $("setup-l1-hint").textContent =
      `Period: ${selectedPeriodBlocks.toLocaleString()} blocks (~${cadLabel}) · Recovery: +${recDelta.toLocaleString()} blocks (~${formatBlocksApprox(recDelta)})`;
  }

  function updateBunkerPreview() {
    const d = Math.max(0, Math.min(3650, Math.floor(Number($("b-days").value) || 0)));
    const h = Math.max(0, Math.min(23, Math.floor(Number($("b-hours").value) || 0)));
    const blocks = daysHoursToBlocks(d, h, 20, 3650);
    const tip = (currentState && currentState.status && currentState.status.current_tip) || 300000;
    const unlockH = tip + blocks;
    const durText = d === 0 && h === 0 ? "min 10m" : `${d}d ${h}h`;
    $("b-lock-preview").textContent =
      `LOCK: ${durText} (${blocks.toLocaleString()} blocks) · UNLOCKS AT #${unlockH.toLocaleString()} · ZERO EARLY EXIT`;
  }

  function updateEscrowPreview() {
    const d = Math.max(0, Math.min(90, Math.floor(Number($("esc-days").value) || 0)));
    const h = Math.max(0, Math.min(23, Math.floor(Number($("esc-hours").value) || 0)));
    const blocks = Math.min(259200, daysHoursToBlocks(d, h, 20, 90));
    const durText = d === 0 && h === 0 ? "min 10m" : `${d > 0 ? `${d}d ` : ""}${h}h`;
    $("esc-preview").textContent =
      `EXPIRES IN ${durText} (${blocks.toLocaleString()} blocks) · COLD REFUND UNLOCKS AFTER EXPIRY`;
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
      `TOTAL PREFUND: ${totalStr} (${cycles} × ${$("sub-rate").value || "0"} + ${feeNoid.toFixed(4)} L1 fees) · ${pBlocks.toLocaleString()} blk/cycle`;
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
          `APPROVAL REQUIRED · ${t.amount_noid} NOID · ${t.vault_id} (#${t.id.slice(0, 8)} · ${secsLeft}s)`
        )
      );
      const contractTag = t.contract_type
        ? `${t.contract_type.toUpperCase()} → ${t.counterparty || t.to}${t.lock_blocks ? ` · Lock ${t.lock_blocks} blk` : ""}`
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
          showToast(e.message || "Approval failed");
        }
      });
      btnReject.addEventListener("click", async () => {
        try {
          await api.decideApproval(t.id, false);
          showToast("Payment rejected.");
          await refresh();
        } catch (e) {
          showToast(e.message || "Reject failed");
        }
      });
      actions.appendChild(btnApprove);
      actions.appendChild(btnReject);
      card.appendChild(info);
      card.appendChild(actions);
      zone.appendChild(card);
    }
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

  function renderActivity(receipts, auditEvents) {
    const feed = $("activity-feed");
    clearEl(feed);

    const items = [];
    for (const r of receipts || []) {
      items.push({
        ts: r.finalized_at_unix || 0,
        blocked: false,
        chipClass: r.kind === "recover" ? "chip chip-due" : "chip chip-safe",
        badge: r.kind === "recover" ? "SWEEP" : "PAID",
        amount: `${formatNoidDisplay(r.amount_noid)} NOID`,
        detail: `${r.to.slice(0, 12)}…${r.to.slice(-6)}${r.memo ? ` · ${r.memo}` : ""}`,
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
            a.outcome === "approval_required"
              ? "chip chip-due"
              : a.event === "simulated_prompt_injection"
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
          "No L1 executions yet. Deposit NOID, connect your AI client on the right, or click 'Test Guardrail' above to run a live prompt-injection simulation."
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

      const isExpanded = expandedProofKeys.has(rowKey);
      const drawer = el("div", isExpanded ? "ledger-proof" : "ledger-proof hidden");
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
      feed.appendChild(row);
      feed.appendChild(drawer);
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
      left.appendChild(
        el(
          "span",
          b.closed ? "chip" : b.can_unlock_now ? "chip chip-safe" : "chip chip-due",
          b.closed ? "UNLOCKED" : b.can_unlock_now ? "READY" : `LOCKED · ${b.approx_time_remaining}`
        )
      );
      left.appendChild(el("div", "mono mt-2", `${b.label} · ${b.balance_noid} NOID`));
      left.appendChild(
        el("div", "contract-meta", `Unlock #${Number(b.unlock_height).toLocaleString()} · ${b.root_address.slice(0, 14)}…`)
      );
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
        left.appendChild(
          el("div", "contract-meta", `Payee ${e.payee_address.slice(0, 14)}… · Cold refund in ${e.approx_time_until_refund}`)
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
        left.appendChild(
          el("span", s.closed ? "chip" : "chip chip-safe", s.closed ? "CLOSED" : `${s.payment_noid} NOID / ${s.approx_period}`)
        );
        left.appendChild(el("div", "mono mt-2", `${s.label} · ${s.balance_noid} NOID left`));
        left.appendChild(
          el("div", "contract-meta", `Paid ${s.claims_paid} cycles · Cold cancel in ${s.approx_time_until_cancel}`)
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

  function renderDashboard(state) {
    currentState = state;
    renderApprovals(state.pendingApprovals || []);

    const dot = $("node-dot");
    dot.className = "dot";
    if (!state.hasVault) {
      if (state.nodeOnline && state.nodeTip) {
        dot.classList.add("ok");
        $("node-label").textContent = `LIVE · #${Number(state.nodeTip).toLocaleString()}`;
      } else {
        dot.classList.add("warn");
        const suffix = (state.settings.rpcUrls || []).length === 2 ? "DUAL HTTPS" : "LOCAL NODE";
        $("node-label").textContent = `OFFLINE (${suffix})`;
      }
    } else if (state.nodeOnline) {
      dot.classList.add("ok");
      $("node-label").textContent = `LIVE · #${Number(state.status.current_tip).toLocaleString()}`;
    } else {
      dot.classList.add("warn");
      $("node-label").textContent = "OFFLINE";
    }

    if (!state.hasVault) {
      creatingNewVault = false;
      if (!rpcFieldInitialized && state.settings && Array.isArray(state.settings.rpcUrls) && state.settings.rpcUrls.length > 0) {
        $("f-rpc").value = state.settings.rpcUrls.join(", ");
        rpcFieldInitialized = true;
      }
      if (!startHeightDirty && state.nodeOnline && Number.isInteger(state.nodeTip) && state.nodeTip >= 279370) {
        $("f-start-height").value = String(state.nodeTip);
        updateSetupSpecPreview(true);
      }
      $("view-setup").classList.remove("hidden");
      $("view-dashboard").classList.add("hidden");
      $("main-nav").classList.add("hidden");
      $("nav-sep").classList.add("hidden");
      $("vault-select").classList.add("hidden");
      $("btn-new-shard").classList.add("hidden");
      $("btn-cancel-new").classList.add("hidden");
      return;
    }

    if (creatingNewVault) {
      $("view-setup").classList.remove("hidden");
      $("view-dashboard").classList.add("hidden");
      $("btn-cancel-new").classList.remove("hidden");
    } else {
      $("view-setup").classList.add("hidden");
      $("view-dashboard").classList.remove("hidden");
    }
    $("main-nav").classList.remove("hidden");
    $("nav-sep").classList.remove("hidden");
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
    // Multi-shard Auto-Routing Fleet Bar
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
    $("badge-backup").textContent = !state.backupExists
      ? "MISSING"
      : st.backup_error
      ? "SYNC ERROR"
      : st.backup_stale
      ? "SYNCING…"
      : `.no1dbackup #${st.backup_seq || 1}`;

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
      sText = "CONFIRMING";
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

    $("dash-rem-budget").textContent = `${st.remaining_budget_noid} / ${st.period_budget_noid}`;
    $("dash-reset-info").textContent = `RESETS ${String(st.approx_time_to_reset || "").toUpperCase()}`;

    const pct =
      st.period_budget_micronoid > 0
        ? Math.max(0, Math.min(100, Math.round((st.remaining_budget_micronoid / st.period_budget_micronoid) * 100)))
        : 0;
    const fill = $("budget-fill");
    fill.className = st.frozen ? "budget-progress frozen" : "budget-progress";
    fill.value = pct;

    const finBox = $("finality-box");
    if (st.pending_tx) {
      finBox.classList.remove("hidden");
      const conf = Math.min(st.pending_tx.confirmations || 0, st.pending_tx.finality_required || 18);
      $("finality-title").textContent =
        st.pending_tx.kind === "recover"
          ? "COLD RECOVERY CONFIRMING ON PARANO1D L1"
          : `CONFIRMING ${st.pending_tx.amount_noid} NOID PAYOUT ON L1`;
      $("finality-count").textContent = `${conf} / ${st.pending_tx.finality_required} blocks`;
      $("finality-bar").max = st.pending_tx.finality_required || 18;
      $("finality-bar").value = conf;
    } else {
      finBox.classList.add("hidden");
    }

    const activeEl = document.activeElement;
    const editingPolicy =
      policyDirty ||
      activeEl === $("p-max-single") ||
      activeEl === $("p-threshold") ||
      activeEl === $("p-allowlist") ||
      activeEl === $("p-require-al") ||
      activeEl === $("p-auto-freeze");
    if (!editingPolicy) {
      const pol = st.policy || {};
      $("p-max-single").value = pol.max_single_pay_noid || "";
      $("p-threshold").value = pol.approval_threshold_noid || "";
      $("p-allowlist").value = (pol.recipient_allowlist || []).join(", ");
      $("p-require-al").checked = Boolean(pol.require_allowlist);
      $("p-auto-freeze").checked = pol.auto_freeze_on_violation !== false;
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
      showToast(e.message || "Failed to refresh vault");
    } finally {
      refreshInFlight = false;
    }
  }

  // Modal close helper (L-1: always clear password fields & pendingColdAction on close)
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

  // Close modal on true backdrop click (ignoring text-selection drags from inside modal) or Escape key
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

  // Top nav tab switcher
  $("main-nav").querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.tab));
  });

  // Onboarding step & preset controls
  $("btn-step-next").addEventListener("click", () => {
    if (validateStep1()) setOnboardingStep(2);
  });
  $("btn-step-back").addEventListener("click", () => setOnboardingStep(1));
  $("step-chip-1").addEventListener("click", () => setOnboardingStep(1));
  $("step-chip-2").addEventListener("click", () => {
    if (validateStep1()) setOnboardingStep(2);
  });

  $("preset-grid").querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("preset-grid").querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("selected"));
      btn.classList.add("selected");
      const p = PRESETS[btn.dataset.preset];
      if (!p) return;
      $("f-label").value = p.label;
      $("f-budget").value = p.budget;
      $("f-reserve").value = p.reserve;
      selectedPeriodBlocks = p.period;
      $("custom-cadence-row").classList.add("hidden");
      $("cadence-group").querySelectorAll(".seg-btn").forEach((c) => {
        c.classList.toggle("active", Number(c.dataset.blocks) === p.period);
      });
      updateSetupSpecPreview(false);
    });
  });

  $("cadence-group").querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("cadence-group").querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      if (btn.dataset.blocks === "custom") {
        $("custom-cadence-row").classList.remove("hidden");
        selectedPeriodBlocks = resolveCustomCadenceBlocks();
      } else {
        $("custom-cadence-row").classList.add("hidden");
        selectedPeriodBlocks = Number(btn.dataset.blocks) || 2880;
      }
      updateSetupSpecPreview(false);
    });
  });

  $("f-cadence-val").addEventListener("input", () => updateSetupSpecPreview(false));
  $("f-cadence-unit").addEventListener("change", () => updateSetupSpecPreview(false));

  $("lifetime-chips").querySelectorAll(".quick-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("lifetime-chips").querySelectorAll(".quick-chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("f-lifetime-days").value = btn.dataset.days;
      updateSetupSpecPreview(true);
    });
  });
  $("f-lifetime-days").addEventListener("input", () => {
    $("lifetime-chips").querySelectorAll(".quick-chip").forEach((b) => {
      b.classList.toggle("active", b.dataset.days === $("f-lifetime-days").value);
    });
    updateSetupSpecPreview(true);
  });
  $("f-start-height").addEventListener("input", () => {
    startHeightDirty = true;
    updateSetupSpecPreview(true);
  });
  ["f-budget", "f-reserve", "f-recover-at"].forEach((id) => {
    $(id).addEventListener("input", () => updateSetupSpecPreview(false));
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
    // Pressing Enter while on Step 1 validates Step 1 and advances to Step 2 instead of submitting.
    if (!$("onboard-step-1").classList.contains("hidden")) {
      if (validateStep1()) setOnboardingStep(2);
      return;
    }
    if (!validateStep1()) {
      setOnboardingStep(1);
      return;
    }
    const recPass = $("f-rec-pass").value;
    const recAddr = $("f-rec-addr").value.trim();
    const bakPass = $("f-bak-pass").value;
    const bakPass2 = $("f-bak-pass2").value;
    if (bakPass.length < 8) {
      showToast(".no1dbackup passphrase must be at least 8 characters.");
      $("f-bak-pass").focus();
      return;
    }
    if (bakPass !== bakPass2) {
      showToast("Backup passphrases do not match.");
      $("f-bak-pass2").focus();
      return;
    }
    if (custodyMode === "generate") {
      if (recPass.length < 8) {
        showToast("Cold recovery passphrase must be at least 8 characters.");
        $("f-rec-pass").focus();
        return;
      }
      if (recPass === bakPass) {
        showToast("Cold recovery passphrase and .no1dbackup passphrase must differ.");
        $("f-bak-pass").focus();
        return;
      }
    } else if (!recAddr) {
      showToast("Enter your existing cold Parano1d address (o1... or noid1...).");
      $("f-rec-addr").focus();
      return;
    }
    const btn = $("btn-create-submit");
    btn.disabled = true;
    btn.textContent = "Verifying L1 Opening & Sealing .no1dbackup…";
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
        startHeight: Number($("f-start-height").value),
        periodBlocks: selectedPeriodBlocks,
        recoverAt: Number($("f-recover-at").value),
        ...(custodyMode === "external" ? { recoveryKey: recAddr } : { recoveryPassphrase: recPass }),
        backupPassphrase: bakPass,
        enableMcpSigning: true,
      });
      $("f-rec-pass").value = "";
      $("f-rec-addr").value = "";
      $("f-bak-pass").value = "";
      $("f-bak-pass2").value = "";
      creatingNewVault = false;
      policyDirty = false;
      setOnboardingStep(1);
      await refresh(res.vaultId);
      switchView("overview");
      openDepositModal();
      showToast("Vault deployed & .no1dbackup verified.");
    } catch (e) {
      showToast(e.message || "Vault deployment failed");
    } finally {
      btn.disabled = false;
      btn.textContent = "Deploy Guarded Vault";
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
      showToast(e.message || "Failed to open Cold Recovery Sheet");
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
      showToast(e.message || "Failed to save RPC preset");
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
      closeModal($("modal-node"));
      showToast("Parano1d RPC endpoints saved.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Invalid RPC endpoints");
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
      showToast("Enter your cold recovery passphrase.");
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
      showToast(e.message || "Cold L1 settlement failed");
    } finally {
      btn.disabled = false;
    }
  });

  // Live Prompt-Injection Attack Simulator
  $("btn-sim-attack").addEventListener("click", async () => {
    if (!currentState) return;
    const btn = $("btn-sim-attack");
    btn.disabled = true;
    try {
      const rep = await api.simulateAttack(currentState.activeVaultId, false);
      showToast(`BLOCKED (${rep.block_code}): ${formatNoidDisplay(rep.attempted_noid)} NOID drain stopped by L1 guardrail.`);
      await refresh();
    } catch (e) {
      showToast(e.message || "Guardrail simulation failed");
    } finally {
      btn.disabled = false;
    }
  });

  // 1-Click MCP Auto-Installer (Claude Desktop & Cursor)
  $("btn-install-mcp").addEventListener("click", async () => {
    try {
      const res = await api.installMcpClient(activeMcpClient);
      showToast(`Installed into ${activeMcpClient === "claudeDesktop" ? "Claude Desktop" : "Cursor"} (backup saved). Restart client to activate.`);
    } catch (e) {
      showToast(e.message || "Auto-install failed — use Copy Config JSON");
    }
  });

  $("btn-freeze").addEventListener("click", async () => {
    if (!currentState || !currentState.status) return;
    const btn = $("btn-freeze");
    btn.disabled = true;
    try {
      const nextFreeze = !currentState.status.frozen;
      await api.setFreeze(currentState.activeVaultId, nextFreeze);
      showToast(nextFreeze ? "Agent frozen immediately." : "Agent spending resumed.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Failed to update freeze state");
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
      box.textContent = rep.ok
        ? `READY · Sweep ${rep.sweep_payout_noid} NOID (fee ${rep.fee_noid} NOID) → ${rep.recovery_key}`
        : `LOCKED · Unlocks in ${rep.approx_time_remaining} (${rep.blocks_remaining} blocks). Use Freeze to halt spending now.`;
    } catch (e) {
      box.textContent = e.message || "Connect a Parano1d node to preview cold sweep.";
    }
  });

  $("btn-exec-recover").addEventListener("click", async () => {
    if (!currentState) return;
    const pass = $("r-pass").value;
    $("r-pass").value = "";
    if (!pass) {
      showToast("Enter your cold recovery passphrase.");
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
      showToast(e.message || "Cold sweep failed");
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

  // Mark Layer-2 Policy dirty on edit so 8s auto-refresh never reverts unsaved inputs/switches
  ["p-max-single", "p-threshold", "p-allowlist"].forEach((id) => {
    $(id).addEventListener("input", () => {
      policyDirty = true;
    });
  });
  ["p-require-al", "p-auto-freeze"].forEach((id) => {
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
        allowlist,
        maxSinglePayNoid: $("p-max-single").value.trim(),
        approvalThresholdNoid: $("p-threshold").value.trim(),
      });
      policyDirty = false;
      showToast("Host guardrails saved.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Failed to save policy");
    } finally {
      btn.disabled = false;
    }
  });

  // Escrows & Subscriptions (Quick Chips + Exact Custom Days/Hours)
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
      showToast("Enter the vendor / counterparty Parano1d address.");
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
      showToast(e.message || "Escrow deploy failed");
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
      showToast("Enter the provider Parano1d address.");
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
      showToast(e.message || "Subscription deploy failed");
    } finally {
      btn.disabled = false;
    }
  });

  // Mark Mobile Alerts dirty on edit so 8s auto-refresh never reverts unsaved inputs/switches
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
      showToast(e.message || "Invalid alert config");
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-test-alert").addEventListener("click", async () => {
    try {
      const res = await api.sendTestAlert();
      showToast(res.sent ? "Test alert delivered." : "Alerts disabled or missing bot/webhook config.");
    } catch (e) {
      showToast(e.message || "Test alert failed");
    }
  });

  // Paranoid Mode modal (H-5: always sync cold owner address + live custom duration preview)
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

  $("btn-master-panic").addEventListener("click", async () => {
    const btn = $("btn-master-panic");
    btn.disabled = true;
    try {
      const res = await api.triggerMasterPanic();
      closeModal($("modal-paranoid"));
      showToast(`MASTER PANIC: Froze ${res.frozenVaults.length} vault(s) & wiped hot sessions.`);
      await refresh();
    } catch (e) {
      showToast(e.message || "Master panic failed");
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-create-bunker").addEventListener("click", async () => {
    const ownerAddress = $("b-owner").value.trim();
    if (!ownerAddress) {
      showToast("Enter your cold owner Parano1d address.");
      $("b-owner").focus();
      return;
    }
    const pass = $("b-bak-pass").value;
    if (pass.length < 8) {
      showToast("Bunker .no1dbackup passphrase must be at least 8 characters.");
      $("b-bak-pass").focus();
      return;
    }
    $("b-bak-pass").value = "";
    const btn = $("btn-create-bunker");
    btn.disabled = true;
    try {
      const tip = (currentState && currentState.status && currentState.status.current_tip) || 300000;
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
      showToast(e.message || "Bunker deploy failed");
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
      showToast("Backup passphrase must be at least 8 characters.");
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
      }
    } catch (e) {
      showToast(e.message || "Export failed");
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-restore-backup").addEventListener("click", async () => {
    const id = $("res-id").value.trim();
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) {
      showToast("Restored Vault ID must be lowercase letters, numbers, '-' or '_'.");
      $("res-id").focus();
      return;
    }
    const pass = $("res-pass").value;
    if (!pass) {
      showToast("Enter the .no1dbackup passphrase.");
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
      showToast(e.message || "Restore failed");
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
      // non-fatal: still load requested vault
    }
    await refresh(nextId);
  });
  $("btn-new-shard").addEventListener("click", () => {
    creatingNewVault = true;
    startHeightDirty = false;
    $("f-rec-pass").value = "";
    $("f-rec-addr").value = "";
    $("f-bak-pass").value = "";
    $("f-bak-pass2").value = "";
    const urls = (currentState && currentState.settings && currentState.settings.rpcUrls) || [];
    $("f-rpc").value = urls.length > 0 ? urls.join(", ") : "http://127.0.0.1:9601";
    if (currentState && currentState.nodeOnline && currentState.status && currentState.status.current_tip > 0) {
      $("f-start-height").value = String(currentState.status.current_tip);
    }
    updateSetupSpecPreview(true);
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
            ? `Synced · tip #${Number(currentState.status.current_tip).toLocaleString()}`
            : "Node offline — showing local vault state."
        );
      }
    } finally {
      btn.disabled = false;
    }
  });

  updateSetupSpecPreview(true);
  updateEscrowPreview();
  updateSubPreview();
  refresh();
  setInterval(() => refresh(), 8000);
})();
