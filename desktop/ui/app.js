"use strict";
/**
 * NOID AI Wallet v0.2 — Consumer Control Center Renderer.
 * Security invariants:
 * - Zero raw HTML injection sinks (100% createElement + textContent).
 * - Zero inline style mutations (native progress elements and CSS classes only).
 * - All privileged actions go strictly through `window.noidWallet` preload bridge.
 */

(function () {
  const api = window.noidWallet;
  let currentState = null;
  let activeMcpClient = "claudeDesktop";
  let activeView = "overview";
  let passModalAction = null;

  const PRESETS = {
    starter: { label: "Starter AI Bot", budget: "10", period: 2880, reserve: "1", days: 30 },
    builder: { label: "My AI Agent", budget: "50", period: 2880, reserve: "10", days: 30 },
    custom: { label: "Custom AI Agent", budget: "25", period: 120, reserve: "5", days: 14 },
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const elNode = $("toast");
    elNode.textContent = msg;
    elNode.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => elNode.classList.add("hidden"), 3400);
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

  function switchView(view) {
    activeView = view;
    $("tab-overview").classList.toggle("hidden", view !== "overview");
    $("tab-contracts").classList.toggle("hidden", view !== "contracts");
    $("tab-alerts").classList.toggle("hidden", view !== "alerts");
    $("main-nav").querySelectorAll(".nav-pill").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === view);
    });
  }

  function setOnboardingStep(step) {
    $("setup-step-1").classList.toggle("hidden", step !== 1);
    $("setup-step-2").classList.toggle("hidden", step !== 2);
    $("step-chip-1").classList.toggle("active", step === 1);
    $("step-chip-2").classList.toggle("active", step === 2);
  }

  function updateSetupHints() {
    const period = Number($("f-period").value) || 0;
    const days = Number($("f-duration-days").value) || 1;
    const hours = (period * 30) / 3600;
    const dayVal = (hours / 24).toFixed(1).replace(/\.0$/, "");
    const periodLabel =
      hours >= 24
        ? `~${dayVal} ${dayVal === "1" ? "day" : "days"}`
        : `~${hours.toFixed(1).replace(/\.0$/, "")} hr`;
    $("hint-period").textContent = `${periodLabel} per budget reset (30s/block)`;
    const blocks = days * 2880;
    $("hint-recover").textContent = `Cold sweep unlocks after ~${days} ${days === 1 ? "day" : "days"} (+${blocks.toLocaleString()} blocks)`;
  }

  function renderQrInto(container, text) {
    clearEl(container);
    if (!text || !window.No1dQr || typeof window.No1dQr.renderSvgElement !== "function") return;
    try {
      const svg = window.No1dQr.renderSvgElement(text, { margin: 2 });
      container.appendChild(svg);
    } catch {
      container.appendChild(el("span", "feed-detail", "QR unavailable"));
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
          `Approval Needed: ${t.amount_noid} NOID · ${t.vault_id} (#${t.id.slice(0, 8)} · ${secsLeft}s)`
        )
      );
      const contractTag = t.contract_type
        ? `${t.contract_type.toUpperCase()} → ${t.counterparty || t.to}${t.lock_blocks ? ` · Lock ${t.lock_blocks} blocks` : ""}`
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
        type: "paid",
        glyph: r.kind === "recover" ? "↙" : "↗",
        badge: r.kind === "recover" ? "Cold Sweep" : "Paid",
        title: `${r.amount_noid} NOID → ${r.to.slice(0, 12)}…${r.to.slice(-6)}`,
        detail: `${r.memo ? `${r.memo} · ` : ""}Verified on L1 · Fee ${r.fee_noid} NOID`,
      });
    }
    for (const a of auditEvents || []) {
      if (
        String(a.outcome || "").startsWith("blocked") ||
        a.outcome === "approval_required" ||
        a.event === "tripwire_auto_freeze"
      ) {
        items.push({
          ts: a.timestamp_unix || 0,
          type: "blocked",
          glyph: "!",
          badge: a.event === "tripwire_auto_freeze" ? "TRIPWIRE FREEZE" : a.outcome.replace(/_/g, " ").toUpperCase(),
          title: a.amount_noid ? `Blocked ${a.amount_noid} NOID attempt` : "Guardrail Triggered",
          detail: a.detail || "Refused by vault guardrail",
        });
      }
    }

    items.sort((a, b) => b.ts - a.ts);

    if (items.length === 0) {
      feed.appendChild(
        el(
          "div",
          "empty-state",
          "No activity yet. Connect your AI agent on the right — it can pay, create L1 escrows, and manage subscriptions autonomously within your guardrail."
        )
      );
      return;
    }

    for (const it of items.slice(0, 30)) {
      const row = el("div", it.type === "blocked" ? "feed-item blocked" : "feed-item");
      const main = el("div", "feed-main");
      main.appendChild(el("div", `feed-icon ${it.type}`, it.glyph));
      const textWrap = el("div");
      textWrap.appendChild(el("span", `feed-badge ${it.type}`, it.badge));
      textWrap.appendChild(el("div", "tabular", it.title));
      textWrap.appendChild(el("div", "feed-detail", it.detail));
      main.appendChild(textWrap);
      const right = el("div", "feed-detail tabular", it.ts ? new Date(it.ts * 1000).toLocaleTimeString() : "");
      row.appendChild(main);
      row.appendChild(right);
      feed.appendChild(row);
    }
  }

  function renderBunkers(bunkers) {
    const box = $("bunker-list");
    if (!box) return;
    clearEl(box);
    if (!bunkers || bunkers.length === 0) return;
    box.appendChild(el("div", "card-subtitle", "Active Paranoid Bunkers (Consensus Time-Locks)"));
    for (const b of bunkers) {
      const row = el("div", "feed-item");
      const left = el("div");
      left.appendChild(
        el(
          "span",
          b.closed ? "feed-badge info" : b.can_unlock_now ? "feed-badge paid" : "feed-badge blocked",
          b.closed ? "UNLOCKED" : b.can_unlock_now ? "READY TO UNLOCK" : `LOCKED · ${b.approx_time_remaining}`
        )
      );
      left.appendChild(el("div", "tabular", `${b.label} · ${b.balance_noid} NOID`));
      left.appendChild(
        el("div", "feed-detail mono", `Unlock #${Number(b.unlock_height).toLocaleString()} · ${b.root_address.slice(0, 16)}…`)
      );
      const btnCopy = el("button", "btn-ghost btn-sm", "Copy Address");
      btnCopy.type = "button";
      btnCopy.addEventListener("click", async () => {
        await api.copyText(b.root_address);
        showToast("Bunker deposit address copied.");
      });
      row.appendChild(left);
      row.appendChild(btnCopy);
      box.appendChild(row);
    }
  }

  function renderContracts(contracts) {
    const escBox = $("escrow-list");
    const subBox = $("sub-list");
    clearEl(escBox);
    clearEl(subBox);

    const escrows = (contracts && contracts.escrows) || [];
    if (escrows.length === 0) {
      escBox.appendChild(el("div", "empty-state", "No escrows yet. Create one above or let your AI agent call wallet_escrow_create."));
    } else {
      for (const e of escrows) {
        const row = el("div", "feed-item");
        const left = el("div");
        left.appendChild(
          el("span", e.closed ? "feed-badge info" : e.can_refund_now ? "feed-badge paid" : "feed-badge info", e.status_label.replace(/_/g, " ").toUpperCase())
        );
        left.appendChild(el("div", "tabular", `${e.memo || e.escrow_id} · ${e.balance_noid} NOID`));
        left.appendChild(el("div", "feed-detail", `Refund unlocks in ${e.approx_time_until_refund} · Payee ${e.payee_address.slice(0, 14)}…`));
        const btn = el("button", "btn-ghost btn-sm", "Copy Addr");
        btn.type = "button";
        btn.addEventListener("click", async () => {
          await api.copyText(e.root_address);
          showToast("Escrow funding address copied.");
        });
        row.appendChild(left);
        row.appendChild(btn);
        escBox.appendChild(row);
      }
    }

    const subs = (contracts && contracts.subscriptions) || [];
    if (subs.length === 0) {
      subBox.appendChild(el("div", "empty-state", "No consensus subscriptions yet. Create one above or let your AI agent call wallet_subscribe."));
    } else {
      for (const s of subs) {
        const row = el("div", "feed-item");
        const left = el("div");
        left.appendChild(el("span", s.closed ? "feed-badge info" : "feed-badge paid", s.closed ? "CLOSED" : `${s.payment_noid} NOID / ${s.approx_period}`));
        left.appendChild(el("div", "tabular", `${s.label} · ${s.balance_noid} NOID left`));
        left.appendChild(el("div", "feed-detail", `Paid ${s.claims_paid} cycles · Sweep unlocks in ${s.approx_time_until_cancel}`));
        const btn = el("button", "btn-ghost btn-sm", "Copy Addr");
        btn.type = "button";
        btn.addEventListener("click", async () => {
          await api.copyText(s.current_root_address);
          showToast("Subscription contract address copied.");
        });
        row.appendChild(left);
        row.appendChild(btn);
        subBox.appendChild(row);
      }
    }
  }

  function renderMcpSnippet() {
    if (!currentState || !currentState.mcpSnippets) return;
    const snip = currentState.mcpSnippets[activeMcpClient];
    if (!snip) return;
    $("mcp-file-hint").textContent = `File: ${snip.fileHint}`;
    $("mcp-json-box").textContent = snip.json;
  }

  function renderDashboard(state) {
    currentState = state;
    renderApprovals(state.pendingApprovals || []);

    const dot = $("node-dot");
    dot.className = "dot";
    if (!state.hasVault) {
      $("node-label").textContent = (state.settings.rpcUrls || []).length === 2 ? "Dual HTTPS" : "Local Node";
    } else if (state.nodeOnline) {
      dot.classList.add("ok");
      $("node-label").textContent = `Live · #${Number(state.status.current_tip).toLocaleString()}`;
    } else {
      dot.classList.add("warn");
      $("node-label").textContent = "Offline Mode";
    }

    if (!state.hasVault) {
      $("view-setup").classList.remove("hidden");
      $("view-dashboard").classList.add("hidden");
      $("main-nav").classList.add("hidden");
      $("vault-select").classList.add("hidden");
      $("btn-new-shard").classList.add("hidden");
      $("btn-cancel-new").classList.add("hidden");
      return;
    }

    $("view-setup").classList.add("hidden");
    $("view-dashboard").classList.remove("hidden");
    $("main-nav").classList.remove("hidden");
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
    $("dash-vault-name").textContent = st.label || st.vault_id;
    $("dash-balance").textContent = st.balance_noid;
    $("badge-reserve").textContent = `Reserve: ${st.reserve_floor_noid} NOID`;
    $("badge-backup").textContent = !state.backupExists
      ? "Backup Missing"
      : st.backup_error
      ? "Backup Error — Export Now"
      : st.backup_stale
      ? "Backup Syncing…"
      : `.no1dbackup Verified (#${st.backup_seq || 1})`;

    const statusBadge = $("badge-status");
    clearEl(statusBadge);
    statusBadge.className = "pill";
    const sDot = el("span", "dot");
    let sText = "Protected by L1";
    if (st.closed) {
      sDot.classList.add("danger");
      sText = "Closed";
    } else if (st.frozen) {
      sDot.classList.add("danger");
      sText = st.policy && st.policy.last_tripwire_reason ? "Tripwire Frozen" : "Frozen";
    } else if (st.busy) {
      sDot.classList.add("warn");
      sText = "Confirming";
    } else {
      statusBadge.classList.add("pill-emerald");
      sDot.classList.add("ok");
    }
    statusBadge.appendChild(sDot);
    statusBadge.appendChild(el("span", null, sText));

    const freezeBtn = $("btn-freeze");
    freezeBtn.textContent = st.frozen ? "Resume Agent" : "Freeze";
    freezeBtn.className = st.frozen ? "btn-amber" : "btn-danger";
    freezeBtn.disabled = Boolean(st.closed);

    $("dash-rem-budget").textContent = `${st.remaining_budget_noid} / ${st.period_budget_noid} NOID`;
    $("dash-reset-info").textContent = `Resets in ${st.approx_time_to_reset}`;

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
          ? "Cold Recovery Confirming on Parano1d L1"
          : `Confirming ${st.pending_tx.amount_noid} NOID Payment`;
      $("finality-count").textContent = `${conf} / ${st.pending_tx.finality_required} blocks`;
      $("finality-bar").max = st.pending_tx.finality_required || 18;
      $("finality-bar").value = conf;
    } else {
      finBox.classList.add("hidden");
    }

    const activeEl = document.activeElement;
    const editingPolicy =
      activeEl === $("p-threshold") ||
      activeEl === $("p-allowlist") ||
      activeEl === $("p-require-al") ||
      activeEl === $("p-auto-freeze");
    if (!editingPolicy) {
      const pol = st.policy || {};
      $("p-threshold").value =
        pol.approval_threshold_micronoid != null ? String(pol.approval_threshold_micronoid / 1_000_000) : "";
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
        : "https://hooks.slack.com/services/... or Discord / custom HTTPS";
      $("a-blocked").checked = state.alerts.notifyOnBlocked !== false;
      $("a-spends").checked = state.alerts.notifyOnSpend !== false;
      $("a-token-hint").textContent = state.alerts.hasTelegramBotToken
        ? "Bot token saved securely (leave blank to keep existing)"
        : "Never echoed back after saving";
    }

    renderBunkers(state.bunkers || []);
    renderContracts(state.contracts || { escrows: [], subscriptions: [] });
    renderActivity(state.receipts, state.auditEvents);
    renderMcpSnippet();
  }

  let refreshInFlight = false;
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

  // Nav switcher
  $("main-nav").querySelectorAll(".nav-pill").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  // Guided onboarding step navigation & presets
  $("btn-next-step").addEventListener("click", () => setOnboardingStep(2));
  $("btn-prev-step").addEventListener("click", () => setOnboardingStep(1));

  document.querySelectorAll(".preset-card").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".preset-card").forEach((b) => b.classList.remove("selected"));
      btn.classList.add("selected");
      const p = PRESETS[btn.dataset.preset];
      if (!p) return;
      $("f-label").value = p.label;
      $("f-budget").value = p.budget;
      $("f-period").value = String(p.period);
      $("f-reserve").value = p.reserve;
      $("f-duration-days").value = String(p.days);
      $("cadence-pills").querySelectorAll(".choice-pill").forEach((c) => {
        c.classList.toggle("active", Number(c.dataset.blocks) === p.period);
      });
      updateSetupHints();
    });
  });

  $("cadence-pills").querySelectorAll(".choice-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("cadence-pills").querySelectorAll(".choice-pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("f-period").value = btn.dataset.blocks;
      updateSetupHints();
    });
  });

  $("f-period").addEventListener("input", updateSetupHints);
  $("f-duration-days").addEventListener("input", updateSetupHints);
  $("f-recovery-addr").addEventListener("input", () => {
    const hasExternal = $("f-recovery-addr").value.trim().length > 0;
    $("wrap-recovery-pass").classList.toggle("hidden", hasExternal);
  });

  $("setup-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("btn-create-vault");
    $("setup-error").textContent = "";
    btn.disabled = true;
    btn.textContent = "Verifying L1 Rules & Saving .no1dbackup…";
    try {
      const startHeight = Number($("f-start").value);
      const periodBlocks = Number($("f-period").value);
      const days = Number($("f-duration-days").value);
      const recoverAt = startHeight + days * 2880;
      const res = await api.createVault({
        label: $("f-label").value,
        budgetNoid: $("f-budget").value,
        reserveNoid: $("f-reserve").value,
        startHeight,
        periodBlocks,
        recoverAt,
        recoveryKey: $("f-recovery-addr").value,
        recoveryPassphrase: $("f-recovery-pass").value,
        backupPassphrase: $("f-passphrase").value,
        enableMcpSigning: true,
      });
      $("f-passphrase").value = "";
      $("f-recovery-pass").value = "";
      setOnboardingStep(1);
      await refresh(res.vaultId);
      switchView("overview");
      openDepositModal();
      showToast("Protected Agent Vault created & .no1dbackup verified!");
    } catch (e) {
      $("setup-error").textContent = e.message || "Vault creation failed";
    } finally {
      btn.disabled = false;
      btn.textContent = "Launch Protected Wallet";
    }
  });

  function openDepositModal() {
    if (!currentState || !currentState.status) return;
    const addr = currentState.status.current_root_address;
    $("deposit-address-text").textContent = addr;
    renderQrInto($("deposit-qr"), addr);
    $("modal-deposit").classList.remove("hidden");
  }

  $("btn-deposit").addEventListener("click", openDepositModal);
  $("close-deposit").addEventListener("click", () => $("modal-deposit").classList.add("hidden"));
  $("btn-copy-deposit").addEventListener("click", async () => {
    if (!currentState || !currentState.status) return;
    await api.copyText(currentState.status.current_root_address);
    showToast("Deposit address copied.");
  });

  async function openSheet() {
    if (!currentState || !currentState.activeVaultId) return;
    await api.openRecoverySheet(currentState.activeVaultId);
  }
  $("btn-print-sheet").addEventListener("click", openSheet);
  $("btn-deposit-sheet").addEventListener("click", openSheet);

  $("btn-freeze").addEventListener("click", async () => {
    if (!currentState || !currentState.status) return;
    const nextFreeze = !currentState.status.frozen;
    await api.setFreeze(currentState.activeVaultId, nextFreeze);
    showToast(nextFreeze ? "Agent frozen immediately." : "Agent spending resumed.");
    await refresh();
  });

  $("btn-recover").addEventListener("click", async () => {
    if (!currentState) return;
    const body = $("recover-preview-body");
    clearEl(body);
    body.appendChild(el("div", "feed-detail", "Running Parano1d L1 dry-run preview…"));
    $("recover-exec-wrap").classList.add("hidden");
    $("modal-recover").classList.remove("hidden");
    try {
      const rep = await api.previewRecovery(currentState.activeVaultId);
      clearEl(body);
      body.appendChild(el("div", null, rep.message || "Preview ready."));
      body.appendChild(el("div", "feed-detail tabular", `Balance: ${rep.balance_noid} NOID · Fee: ${rep.fee_noid} NOID`));
      body.appendChild(el("div", "feed-detail tabular", `Net Cold Sweep: ${rep.sweep_payout_noid} NOID`));
      body.appendChild(el("div", "addr-box", `Destination: ${rep.recovery_key}`));
      if (rep.ok) {
        $("recover-exec-wrap").classList.remove("hidden");
      } else {
        body.appendChild(
          el("div", "feed-detail", `Unlocks in ${rep.approx_time_remaining} (${rep.blocks_remaining} blocks). Use Freeze to stop agent spending immediately.`)
        );
      }
    } catch (e) {
      clearEl(body);
      body.appendChild(el("div", "feed-detail", e.message || "Connect a Parano1d node to preview sweep."));
    }
  });
  $("close-recover").addEventListener("click", () => $("modal-recover").classList.add("hidden"));

  $("btn-confirm-recover").addEventListener("click", async () => {
    const pass = $("recover-pass").value;
    $("recover-pass").value = "";
    if (!pass || !currentState) return;
    try {
      await api.executeRecovery(currentState.activeVaultId, pass);
      $("modal-recover").classList.add("hidden");
      showToast("Cold recovery sweep submitted!");
      await refresh();
    } catch (e) {
      showToast(e.message || "Recovery failed");
    }
  });

  // MCP client tabs & copy
  $("mcp-tabs").querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("mcp-tabs").querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeMcpClient = btn.dataset.client;
      renderMcpSnippet();
    });
  });

  $("btn-copy-mcp").addEventListener("click", async () => {
    if (!currentState || !currentState.mcpSnippets) return;
    await api.copyText(currentState.mcpSnippets[activeMcpClient].json);
    showToast(`${currentState.mcpSnippets[activeMcpClient].name} MCP config copied!`);
  });

  $("btn-copy-doctor").addEventListener("click", async () => {
    if (!currentState || !currentState.mcpSnippets) return;
    await api.copyText(currentState.mcpSnippets.cliQuickTest);
    showToast("Connection test command copied.");
  });

  $("btn-copy-headless").addEventListener("click", async () => {
    const rec = (currentState && currentState.status && currentState.status.recovery_key) || "<YOUR_COLD_O1_ADDRESS>";
    await api.copyText(`node mcp/setup.js --data-dir ~/.noid-agent --recovery-key ${rec} --budget-noid 50 --period-blocks 2880 --reserve-noid 10`);
    showToast("Autonomous headless AI setup command copied!");
  });

  // Host guardrails save
  $("policy-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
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
        approvalThresholdNoid: $("p-threshold").value.trim(),
      });
      showToast("Guardrails saved.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Failed to save guardrails");
    }
  });

  // v0.2 Escrow & Subscription forms
  $("escrow-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!currentState) return;
    try {
      const rep = await api.createEscrow({
        vaultId: currentState.activeVaultId,
        payeeAddress: $("e-payee").value.trim(),
        expiryBlocks: Number($("e-expiry").value),
        memo: $("e-memo").value.trim(),
      });
      $("e-payee").value = "";
      $("e-memo").value = "";
      await api.copyText(rep.root_address);
      showToast("L1 Escrow created! Deposit address copied.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Escrow creation failed");
    }
  });

  $("sub-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!currentState) return;
    try {
      const rep = await api.createSubscription({
        vaultId: currentState.activeVaultId,
        providerAddress: $("s-provider").value.trim(),
        paymentNoid: $("s-payment").value.trim(),
        periodBlocks: Number($("s-period").value),
        periods: Number($("s-periods").value),
        label: $("s-label").value.trim(),
      });
      $("s-provider").value = "";
      await api.copyText(rep.root_address);
      showToast("Consensus Subscription created! Funding address copied.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Subscription creation failed");
    }
  });

  // v0.2 Mobile & Telegram Alerts form
  $("alerts-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const token = $("a-token").value.trim();
    $("a-token").value = "";
    try {
      await api.saveAlerts({
        enabled: $("a-enabled").checked,
        telegramBotToken: token || undefined,
        telegramChatId: $("a-chatid").value.trim(),
        webhookUrl: $("a-webhook").value.trim(),
        notifyOnBlocked: $("a-blocked").checked,
        notifyOnSpend: $("a-spends").checked,
        notifyOnApproval: $("a-spends").checked,
      });
      showToast("Mobile alert settings saved securely.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Invalid alert settings");
    }
  });

  $("btn-test-alert").addEventListener("click", async () => {
    try {
      const res = await api.sendTestAlert();
      showToast(res.sent ? "Test alert delivered!" : "Alerts disabled or missing bot/webhook config.");
    } catch (e) {
      showToast(e.message || "Test alert failed");
    }
  });

  // Paranoid Mode & Master Panic modal
  function updateBunkerHint() {
    const blocks = Number($("b-lock-blocks").value) || 0;
    const hrs = (blocks * 30) / 3600;
    const days = (hrs / 24).toFixed(1).replace(/\.0$/, "");
    $("b-lock-hint").textContent =
      hrs >= 24 ? `~${days} ${days === "1" ? "day" : "days"} (30s/block)` : `~${hrs.toFixed(1).replace(/\.0$/, "")} hr (30s/block)`;
  }

  $("btn-paranoid").addEventListener("click", () => {
    if (currentState && currentState.status && currentState.status.recovery_key && !$("b-owner").value) {
      $("b-owner").value = currentState.status.recovery_key;
    }
    updateBunkerHint();
    $("modal-paranoid").classList.remove("hidden");
  });
  $("close-paranoid").addEventListener("click", () => $("modal-paranoid").classList.add("hidden"));
  $("b-lock-blocks").addEventListener("input", updateBunkerHint);
  $("bunker-presets").querySelectorAll(".choice-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("bunker-presets").querySelectorAll(".choice-pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      $("b-lock-blocks").value = btn.dataset.blocks;
      updateBunkerHint();
    });
  });

  $("btn-master-panic").addEventListener("click", async () => {
    try {
      const res = await api.triggerMasterPanic();
      showToast(`MASTER PANIC: Froze ${res.frozenVaults.length} vault(s) & wiped hot sessions.`);
      await refresh();
    } catch (e) {
      showToast(e.message || "Master panic failed");
    }
  });

  $("bunker-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("btn-create-bunker");
    const pass = $("b-backup-pass").value;
    $("b-backup-pass").value = "";
    btn.disabled = true;
    try {
      const tip = (currentState && currentState.status && currentState.status.current_tip) || 300_000;
      const unlockHeight = tip + Number($("b-lock-blocks").value);
      const created = await api.createParanoidBunker({
        label: $("b-label").value,
        ownerAddress: $("b-owner").value.trim(),
        unlockHeight,
        backupPassphrase: pass,
      });
      await api.copyText(created.root_address);
      showToast("Paranoid Bunker created & .no1dbackup verified! Deposit address copied.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Failed to create Paranoid Bunker");
    } finally {
      btn.disabled = false;
    }
  });

  // Node modal
  $("btn-node-pill").addEventListener("click", () => {
    const urls = (currentState && currentState.settings && currentState.settings.rpcUrls) || [];
    $("n-rpc1").value = urls[0] || "http://127.0.0.1:18545";
    $("n-rpc2").value = urls[1] || "";
    $("modal-node").classList.remove("hidden");
  });
  $("close-node").addEventListener("click", () => $("modal-node").classList.add("hidden"));
  $("node-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const rpcUrls = [$("n-rpc1").value.trim(), $("n-rpc2").value.trim()].filter(Boolean);
    try {
      await api.saveSettings({
        rpcUrls,
        activeVaultId: currentState ? currentState.activeVaultId : null,
      });
      $("modal-node").classList.add("hidden");
      showToast("Parano1d node settings saved.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Invalid node settings");
    }
  });

  // Export / Restore modal
  function openPassModal(mode) {
    passModalAction = mode;
    $("pass-input").value = "";
    $("pass-vault-id-wrap").classList.toggle("hidden", mode !== "restore");
    $("pass-modal-title").textContent = mode === "restore" ? "Restore Encrypted Backup" : "Export Encrypted Backup";
    $("pass-modal-sub").textContent =
      mode === "restore"
        ? "Decrypt and verify all 699-byte openings & receipts from a .no1dbackup file."
        : "Save a verified Argon2id + XChaCha20-Poly1305 archive.";
    $("modal-pass").classList.remove("hidden");
  }
  $("btn-export-backup").addEventListener("click", () => openPassModal("export"));
  $("btn-open-restore").addEventListener("click", () => openPassModal("restore"));
  $("close-pass").addEventListener("click", () => $("modal-pass").classList.add("hidden"));

  $("pass-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const pass = $("pass-input").value;
    $("pass-input").value = "";
    $("modal-pass").classList.add("hidden");
    try {
      if (passModalAction === "export" && currentState) {
        const res = await api.exportBackupDialog(currentState.activeVaultId, pass);
        if (!res.canceled) showToast("Encrypted .no1dbackup saved & verified.");
      } else if (passModalAction === "restore") {
        const res = await api.restoreBackupDialog($("pass-vault-id").value.trim(), pass);
        if (!res.canceled) {
          showToast("Vault restored from .no1dbackup!");
          await refresh($("pass-vault-id").value.trim());
        }
      }
    } catch (e) {
      showToast(e.message || "Backup operation failed");
    }
  });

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

  updateSetupHints();
  refresh();
  setInterval(() => refresh(), 8000);
})();
