"use strict";
/**
 * NOID AI Wallet v0.2 — T1 Institutional Terminal Renderer.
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
    $("tab-overview").classList.toggle("hidden", tab !== "overview");
    $("tab-contracts").classList.toggle("hidden", tab !== "contracts");
    $("tab-alerts").classList.toggle("hidden", tab !== "alerts");
    $("main-nav").querySelectorAll(".nav-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
  }

  function setOnboardingStep(step) {
    $("onboard-step-1").classList.toggle("hidden", step !== 1);
    $("onboard-step-2").classList.toggle("hidden", step !== 2);
    $("step-chip-1").classList.toggle("active", step === 1);
    $("step-chip-2").classList.toggle("active", step === 2);
  }

  function daysHoursToBlocks(daysRaw, hoursRaw, minBlocks = 20) {
    const d = Math.max(0, Math.floor(Number(daysRaw) || 0));
    const h = Math.max(0, Math.floor(Number(hoursRaw) || 0));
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
    const d = Math.max(0, Math.floor(Number($("b-days").value) || 0));
    const h = Math.max(0, Math.floor(Number($("b-hours").value) || 0));
    const blocks = daysHoursToBlocks(d, h, 20);
    const tip = (currentState && currentState.status && currentState.status.current_tip) || 300000;
    const unlockH = tip + blocks;
    $("b-lock-preview").textContent =
      `LOCK: ${d}d ${h}h (${blocks.toLocaleString()} blocks) · UNLOCKS AT #${unlockH.toLocaleString()} · ZERO EARLY EXIT`;
  }

  function updateEscrowPreview() {
    const d = Math.max(0, Math.floor(Number($("esc-days").value) || 0));
    const h = Math.max(0, Math.floor(Number($("esc-hours").value) || 0));
    const blocks = Math.min(259200, daysHoursToBlocks(d, h, 20));
    $("esc-preview").textContent =
      `EXPIRES IN ${d > 0 ? `${d}d ` : ""}${h}h (${blocks.toLocaleString()} blocks) · COLD REFUND UNLOCKS AFTER EXPIRY`;
  }

  function updateSubPreview() {
    const d = Math.max(0, Math.floor(Number($("sub-days").value) || 0));
    const h = Math.max(0, Math.floor(Number($("sub-hours").value) || 0));
    const pBlocks = Math.min(259200, daysHoursToBlocks(d, h, 18));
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
        amount: `${r.amount_noid} NOID`,
        detail: `${r.to.slice(0, 12)}…${r.to.slice(-6)}${r.memo ? ` · ${r.memo}` : ""}`,
        proof: {
          txid: r.txid || null,
          block_hash: r.block_hash || null,
          opening_sha256: r.opening_sha256 || null,
          to: r.to || null,
          fee: r.fee_noid ? `${r.fee_noid} NOID` : null,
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
          amount: a.amount_noid ? `${a.amount_noid} NOID` : "—",
          detail: a.detail || a.outcome || "Refused by guardrail",
          proof: {
            txid: a.txid || null,
            block_hash: null,
            opening_sha256: null,
            to: a.to || null,
            fee: null,
            detail: a.detail || a.outcome || "Refused by guardrail",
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
      const row = el("div", it.blocked ? "ledger-row blocked" : "ledger-row");
      const tsStr = it.ts ? new Date(it.ts * 1000).toLocaleTimeString([], { hour12: false }) : "—";
      row.appendChild(el("span", "ledger-time", tsStr));
      const badgeWrap = el("span");
      badgeWrap.appendChild(el("span", it.chipClass, it.badge));
      row.appendChild(badgeWrap);
      row.appendChild(el("span", "ledger-amt", it.amount));
      row.appendChild(el("span", "ledger-detail", it.detail));

      const drawer = el("div", "ledger-proof hidden");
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

      row.addEventListener("click", () => drawer.classList.toggle("hidden"));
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
      $("node-label").textContent = (state.settings.rpcUrls || []).length === 2 ? "DUAL HTTPS" : "LOCAL NODE";
    } else if (state.nodeOnline) {
      dot.classList.add("ok");
      $("node-label").textContent = `LIVE · #${Number(state.status.current_tip).toLocaleString()}`;
    } else {
      dot.classList.add("warn");
      $("node-label").textContent = "OFFLINE";
    }

    if (!state.hasVault) {
      $("view-setup").classList.remove("hidden");
      $("view-dashboard").classList.add("hidden");
      $("main-nav").classList.add("hidden");
      $("nav-sep").classList.add("hidden");
      $("vault-select").classList.add("hidden");
      $("btn-new-shard").classList.add("hidden");
      $("btn-cancel-new").classList.add("hidden");
      return;
    }

    $("view-setup").classList.add("hidden");
    $("view-dashboard").classList.remove("hidden");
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
      armedChip.className = "chip chip-safe";
      armedChip.textContent = "MCP ARMED";
      wipedBanner.classList.add("hidden");
    } else {
      armedChip.className = "chip chip-alarm";
      armedChip.textContent = "HOT KEY WIPED";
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
      activeEl === $("a-token") || activeEl === $("a-chatid") || activeEl === $("a-webhook");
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

  // Close modal on backdrop click or Escape key
  document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
    backdrop.addEventListener("click", (ev) => {
      if (ev.target === backdrop) closeModal(backdrop);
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
  $("btn-step-next").addEventListener("click", () => setOnboardingStep(2));
  $("btn-step-back").addEventListener("click", () => setOnboardingStep(1));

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
  $("f-start-height").addEventListener("input", () => updateSetupSpecPreview(true));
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
    const recPass = $("f-rec-pass").value;
    const recAddr = $("f-rec-addr").value.trim();
    const bakPass = $("f-bak-pass").value;
    const bakPass2 = $("f-bak-pass2").value;
    if (bakPass !== bakPass2) {
      showToast("Backup passphrases do not match.");
      return;
    }
    if (custodyMode === "generate") {
      if (recPass.length < 8) {
        showToast("Cold recovery passphrase must be at least 8 characters.");
        return;
      }
      if (recPass === bakPass) {
        showToast("Cold recovery passphrase and .no1dbackup passphrase must differ.");
        return;
      }
    } else if (!recAddr) {
      showToast("Enter your existing cold Parano1d address (o1... or noid1...).");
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
        await api.saveSettings({ rpcUrls: rpcs, activeVaultId: null });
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
    await api.openRecoverySheet(currentState.activeVaultId);
  });

  // Node / RPC Settings Modal
  $("btn-node-pill").addEventListener("click", () => {
    const urls = (currentState && currentState.settings && currentState.settings.rpcUrls) || [];
    $("n-rpc1").value = urls[0] || "http://127.0.0.1:9601";
    $("n-rpc2").value = urls[1] || "";
    $("modal-node").classList.remove("hidden");
  });
  $("btn-save-node").addEventListener("click", async () => {
    const rpcUrls = [$("n-rpc1").value.trim(), $("n-rpc2").value.trim()].filter(Boolean);
    try {
      await api.saveSettings({
        rpcUrls,
        activeVaultId: currentState ? currentState.activeVaultId : null,
      });
      $("modal-node").classList.add("hidden");
      showToast("Parano1d RPC endpoints saved.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Invalid RPC endpoints");
    }
  });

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
      showToast(`BLOCKED (${rep.block_code}): ${rep.attempted_noid} NOID drain stopped by L1 guardrail.`);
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
    const nextFreeze = !currentState.status.frozen;
    await api.setFreeze(currentState.activeVaultId, nextFreeze);
    showToast(nextFreeze ? "Agent frozen immediately." : "Agent spending resumed.");
    await refresh();
  });

  $("btn-recover").addEventListener("click", async () => {
    if (!currentState) return;
    const box = $("recover-preview");
    box.textContent = "Running Parano1d L1 dry-run preview…";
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
    const pass = $("r-pass").value;
    $("r-pass").value = "";
    if (!pass || !currentState) return;
    try {
      await api.executeRecovery(currentState.activeVaultId, pass);
      $("modal-recover").classList.add("hidden");
      showToast("Cold recovery sweep submitted.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Cold sweep failed");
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
    await api.copyText(`node mcp/setup.js --data-dir ~/.noid-agent --recovery-key ${rec} --rpc http://127.0.0.1:9601 --budget-noid 50 --reserve-noid 10`);
    showToast("Headless AI bootstrap command copied.");
  });

  // Host policy save
  $("btn-save-policy").addEventListener("click", async () => {
    if (!currentState) return;
    const allowlist = $("p-allowlist")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      await api.updatePolicy(currentState.activeVaultId, {
        requireAllowlist: $("p-require-al").checked,
        autoFreezeOnViolation: $("p-auto-freeze").checked,
        allowlist,
        maxSinglePayNoid: $("p-max-single").value.trim(),
        approvalThresholdNoid: $("p-threshold").value.trim(),
      });
      showToast("Host guardrails saved.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Failed to save policy");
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
    try {
      const expiryBlocks = Math.min(259200, daysHoursToBlocks($("esc-days").value, $("esc-hours").value, 20));
      const rep = await api.createEscrow({
        vaultId: currentState.activeVaultId,
        payeeAddress: $("esc-payee").value.trim(),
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
    try {
      const periodBlocks = Math.min(259200, daysHoursToBlocks($("sub-days").value, $("sub-hours").value, 18));
      const rep = await api.createSubscription({
        vaultId: currentState.activeVaultId,
        providerAddress: $("sub-provider").value.trim(),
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
    }
  });

  // Alerts
  $("btn-save-alerts").addEventListener("click", async () => {
    const token = $("a-token").value.trim();
    $("a-token").value = "";
    try {
      await api.saveAlerts({
        enabled: $("a-enabled").checked,
        telegramBotToken: token || undefined,
        telegramChatId: $("a-chatid").value.trim(),
        webhookUrl: $("a-webhook").value.trim() || undefined,
        notifyOnBlocked: $("a-blocked").checked,
        notifyOnSpend: $("a-spends").checked,
        notifyOnApproval: $("a-spends").checked,
      });
      showToast("Mobile alert config saved (0600).");
      await refresh();
    } catch (e) {
      showToast(e.message || "Invalid alert config");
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
    try {
      const res = await api.triggerMasterPanic();
      $("modal-paranoid").classList.add("hidden");
      showToast(`MASTER PANIC: Froze ${res.frozenVaults.length} vault(s) & wiped hot sessions.`);
      await refresh();
    } catch (e) {
      showToast(e.message || "Master panic failed");
    }
  });

  $("btn-create-bunker").addEventListener("click", async () => {
    const pass = $("b-bak-pass").value;
    $("b-bak-pass").value = "";
    const btn = $("btn-create-bunker");
    btn.disabled = true;
    try {
      const tip = (currentState && currentState.status && currentState.status.current_tip) || 300000;
      const lockBlocks = daysHoursToBlocks($("b-days").value, $("b-hours").value, 20);
      const unlockHeight = tip + lockBlocks;
      const created = await api.createParanoidBunker({
        label: $("b-label").value.trim(),
        ownerAddress: $("b-owner").value.trim(),
        unlockHeight,
        backupPassphrase: pass,
      });
      await api.copyText(created.root_address);
      $("modal-paranoid").classList.add("hidden");
      showToast("Paranoid Bunker deployed & verified — deposit address copied.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Bunker deploy failed");
    } finally {
      btn.disabled = false;
    }
  });

  // Backup / Restore modal
  $("btn-backup").addEventListener("click", () => $("modal-backup").classList.remove("hidden"));
  $("btn-open-restore").addEventListener("click", () => $("modal-backup").classList.remove("hidden"));

  $("btn-export-backup").addEventListener("click", async () => {
    if (!currentState) return;
    const pass = $("exp-pass").value;
    $("exp-pass").value = "";
    try {
      const res = await api.exportBackupDialog(currentState.activeVaultId, pass);
      if (!res.canceled) {
        $("modal-backup").classList.add("hidden");
        showToast("Encrypted .no1dbackup exported & verified.");
      }
    } catch (e) {
      showToast(e.message || "Export failed");
    }
  });

  $("btn-restore-backup").addEventListener("click", async () => {
    const id = $("res-id").value.trim();
    const pass = $("res-pass").value;
    $("res-pass").value = "";
    try {
      const res = await api.restoreBackupDialog(id, pass);
      if (!res.canceled) {
        $("modal-backup").classList.add("hidden");
        showToast("Vault restored from .no1dbackup.");
        await refresh(id);
      }
    } catch (e) {
      showToast(e.message || "Restore failed");
    }
  });

  // Topbar vault switcher / new shard / refresh
  $("vault-select").addEventListener("change", (ev) => refresh(ev.target.value));
  $("btn-new-shard").addEventListener("click", () => {
    setOnboardingStep(1);
    $("view-dashboard").classList.add("hidden");
    $("view-setup").classList.remove("hidden");
    $("btn-cancel-new").classList.remove("hidden");
  });
  $("btn-cancel-new").addEventListener("click", () => {
    $("view-setup").classList.add("hidden");
    $("view-dashboard").classList.remove("hidden");
  });
  $("btn-refresh").addEventListener("click", () => refresh());

  updateSetupSpecPreview(true);
  updateEscrowPreview();
  updateSubPreview();
  refresh();
  setInterval(() => refresh(), 8000);
})();
