"use strict";
/**
 * NOID AI Wallet — 1-Screen Renderer Controller.
 * Security invariants:
 * - Zero raw HTML injection sinks (100% createElement + textContent).
 * - Zero inline style mutations (native progress elements and CSS classes only).
 * - All privileged actions go strictly through `window.noidWallet` preload bridge.
 */

(function () {
  const api = window.noidWallet;
  let currentState = null;
  let activeMcpClient = "claudeDesktop";
  let passModalAction = null;

  const PRESETS = {
    starter: { label: "Starter AI Agent", budget: "10", period: 2880, reserve: "1", days: 30 },
    builder: { label: "Active Builder Agent", budget: "50", period: 2880, reserve: "10", days: 30 },
    custom: { label: "Custom AI Agent", budget: "25", period: 288, reserve: "5", days: 14 },
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 3200);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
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
          `Human Approval Requested: ${t.amount_noid} NOID · Vault ${t.vault_id} (#${t.id.slice(0, 8)} · ${secsLeft}s left)`
        )
      );
      info.appendChild(
        el(
          "div",
          "approval-meta mono",
          `To: ${t.to}${t.memo ? `  ·  Memo: ${t.memo}` : ""}`
        )
      );
      const actions = el("div", "row");
      const btnApprove = el("button", "btn-primary btn-sm", "Approve Payment");
      const btnReject = el("button", "btn-danger btn-sm", "Reject");
      btnApprove.addEventListener("click", async () => {
        try {
          await api.decideApproval(t.id, true);
          showToast("Payment approved — agent is signing within L1 cap.");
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
        badge: r.kind === "recover" ? "Cold Recovery Verified" : "Verified Payout",
        title: `${r.amount_noid} NOID → ${r.to.slice(0, 14)}…${r.to.slice(-6)}`,
        detail: `${r.memo ? `${r.memo} · ` : ""}Block #${r.inclusion_height} · Fee ${r.fee_noid} NOID`,
      });
    }
    for (const a of auditEvents || []) {
      if (String(a.outcome || "").startsWith("blocked") || a.outcome === "approval_required") {
        items.push({
          ts: a.timestamp_unix || 0,
          type: "blocked",
          badge: a.outcome.replace(/_/g, " ").toUpperCase(),
          title: a.amount_noid ? `Blocked ${a.amount_noid} NOID attempt` : "Blocked agent attempt",
          detail: a.detail || "Refused by vault guardrail",
        });
      }
    }

    items.sort((a, b) => b.ts - a.ts);

    if (items.length === 0) {
      feed.appendChild(
        el("div", "empty-state", "No spends or blocked attempts yet. Copy the MCP config on the right to connect your AI agent.")
      );
      return;
    }

    for (const it of items.slice(0, 30)) {
      const row = el("div", it.type === "blocked" ? "feed-item blocked" : "feed-item");
      const left = el("div");
      left.appendChild(el("span", `feed-badge ${it.type}`, it.badge));
      left.appendChild(el("div", "tabular", it.title));
      left.appendChild(el("div", "feed-detail", it.detail));
      const right = el("div", "feed-detail tabular", it.ts ? new Date(it.ts * 1000).toLocaleTimeString() : "");
      row.appendChild(left);
      row.appendChild(right);
      feed.appendChild(row);
    }
  }

  function renderMcpSnippet() {
    if (!currentState || !currentState.mcpSnippets) return;
    const snip = currentState.mcpSnippets[activeMcpClient];
    if (!snip) return;
    $("mcp-file-hint").textContent = `Config path: ${snip.fileHint}`;
    $("mcp-json-box").textContent = snip.json;
  }

  function renderDashboard(state) {
    currentState = state;
    renderApprovals(state.pendingApprovals || []);

    // Topbar node indicator
    const dot = $("node-dot");
    dot.className = "dot";
    if (!state.hasVault) {
      $("node-label").textContent = (state.settings.rpcUrls || []).length === 2 ? "Dual HTTPS Ready" : "Local Node Mode";
    } else if (state.nodeOnline) {
      dot.classList.add("ok");
      $("node-label").textContent =
        (state.settings.rpcUrls || []).length === 2
          ? `Dual HTTPS · #${state.status.current_tip}`
          : `Parano1d · #${state.status.current_tip}`;
    } else {
      dot.classList.add("warn");
      $("node-label").textContent = "Offline (Cached State)";
    }

    if (!state.hasVault) {
      $("view-setup").classList.remove("hidden");
      $("view-dashboard").classList.add("hidden");
      $("vault-select").classList.add("hidden");
      $("btn-new-shard").classList.add("hidden");
      $("btn-cancel-new").classList.add("hidden");
      return;
    }

    $("view-setup").classList.add("hidden");
    $("view-dashboard").classList.remove("hidden");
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
    $("dash-vault-name").textContent = `${st.label} (${st.vault_id})`;
    $("dash-balance").textContent = st.balance_noid;
    $("badge-reserve").textContent = `Reserve Floor: ${st.reserve_floor_noid} NOID`;
    $("badge-backup").textContent = !state.backupExists
      ? "Backup Missing"
      : st.backup_error
      ? "Backup Refresh Failed — Export Now"
      : st.backup_stale
      ? "Backup Stale — Syncing"
      : `.no1dbackup Verified (#${st.backup_seq || 1})`;

    const statusBadge = $("badge-status");
    clearEl(statusBadge);
    const sDot = el("span", "dot");
    let sText = "Guardrail Active";
    if (st.closed) {
      sDot.classList.add("danger");
      sText = "Vault Closed";
    } else if (st.frozen) {
      sDot.classList.add("danger");
      sText = "Agent Frozen (Kill-Switch)";
    } else if (st.busy) {
      sDot.classList.add("warn");
      sText = "Confirming Spend";
    } else {
      sDot.classList.add("ok");
    }
    statusBadge.appendChild(sDot);
    statusBadge.appendChild(el("span", null, sText));

    const freezeBtn = $("btn-freeze");
    freezeBtn.textContent = st.frozen ? "Resume Agent" : "Freeze Agent Now";
    freezeBtn.className = st.frozen ? "btn-amber" : "btn-danger";
    freezeBtn.disabled = Boolean(st.closed);

    $("dash-rem-budget").textContent = `${st.remaining_budget_noid} / ${st.period_budget_noid} NOID`;
    $("dash-reset-info").textContent = `Resets at block #${st.next_reset_height.toLocaleString()} (${st.approx_time_to_reset})`;

    const pct =
      st.period_budget_micronoid > 0
        ? Math.max(0, Math.min(100, Math.round((st.remaining_budget_micronoid / st.period_budget_micronoid) * 100)))
        : 0;
    const fill = $("budget-fill");
    fill.className = st.frozen ? "budget-progress frozen" : "budget-progress";
    fill.value = pct;

    // Live Finality <progress> Bar
    const finBox = $("finality-box");
    if (st.pending_tx) {
      finBox.classList.remove("hidden");
      const conf = Math.min(st.pending_tx.confirmations || 0, st.pending_tx.finality_required || 18);
      $("finality-title").textContent =
        st.pending_tx.kind === "recover"
          ? "Cold Recovery Sweep Confirming on Parano1d L1"
          : `Confirming ${st.pending_tx.amount_noid} NOID Payment on Parano1d L1`;
      $("finality-count").textContent = `${conf} / ${st.pending_tx.finality_required} blocks`;
      $("finality-bar").max = st.pending_tx.finality_required || 18;
      $("finality-bar").value = conf;
    } else {
      finBox.classList.add("hidden");
    }

    // Host Policy form (M7: never overwrite inputs while user is actively editing them).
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

    renderBunkers(state.bunkers || []);
    renderActivity(state.receipts, state.auditEvents);
    renderMcpSnippet();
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
          b.closed ? "UNLOCKED & CLOSED" : b.can_unlock_now ? "READY TO UNLOCK" : `LOCKED · ${b.approx_time_remaining}`
        )
      );
      left.appendChild(el("div", "tabular", `${b.label} · ${b.balance_noid} NOID`));
      left.appendChild(
        el(
          "div",
          "feed-detail mono",
          `Unlock block #${Number(b.unlock_height).toLocaleString()} · Deposit: ${b.root_address.slice(0, 18)}…`
        )
      );
      const btnCopy = el("button", "btn-ghost btn-sm", "Copy QR Addr");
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

  async function refresh(vaultId) {
    try {
      const state = await api.getState(vaultId || (currentState && currentState.activeVaultId));
      renderDashboard(state);
    } catch (e) {
      showToast(e.message || "Failed to refresh vault state");
    }
  }

  // Preset cards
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
      updateSetupHints();
    });
  });

  $("f-period").addEventListener("input", updateSetupHints);
  $("f-duration-days").addEventListener("input", updateSetupHints);
  $("f-recovery-addr").addEventListener("input", () => {
    const hasExternal = $("f-recovery-addr").value.trim().length > 0;
    $("wrap-recovery-pass").classList.toggle("hidden", hasExternal);
  });

  // Create vault form
  $("setup-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("btn-create-vault");
    $("setup-error").textContent = "";
    btn.disabled = true;
    btn.textContent = "Verifying L1 Rules & Saving .no1dbackup...";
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
      await refresh(res.vaultId);
      openDepositModal();
      showToast("Agent Vault created & encrypted .no1dbackup verified!");
    } catch (e) {
      $("setup-error").textContent = e.message || "Vault creation failed";
    } finally {
      btn.disabled = false;
      btn.textContent = "Create Protected Agent Vault";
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

  // Instant Freeze toggle
  $("btn-freeze").addEventListener("click", async () => {
    if (!currentState || !currentState.status) return;
    const nextFreeze = !currentState.status.frozen;
    await api.setFreeze(currentState.activeVaultId, nextFreeze);
    showToast(nextFreeze ? "Agent frozen immediately." : "Agent spending resumed.");
    await refresh();
  });

  // Cold Recovery Dry-Run Modal
  $("btn-recover").addEventListener("click", async () => {
    if (!currentState) return;
    const body = $("recover-preview-body");
    clearEl(body);
    body.appendChild(el("div", "feed-detail", "Running Parano1d L1 dry-run preview..."));
    $("recover-exec-wrap").classList.add("hidden");
    $("modal-recover").classList.remove("hidden");
    try {
      const rep = await api.previewRecovery(currentState.activeVaultId);
      clearEl(body);
      body.appendChild(el("div", null, rep.message || "Preview ready."));
      body.appendChild(el("div", "feed-detail tabular", `Current Balance: ${rep.balance_noid} NOID · Network Fee: ${rep.fee_noid} NOID`));
      body.appendChild(el("div", "feed-detail tabular", `Net Cold Sweep Payout: ${rep.sweep_payout_noid} NOID`));
      body.appendChild(el("div", "addr-box", `Cold Destination: ${rep.recovery_key}`));
      if (rep.ok) {
        $("recover-exec-wrap").classList.remove("hidden");
      } else {
        body.appendChild(
          el(
            "div",
            "feed-detail",
            `Blocks until L1 cold sweep unlock: ${rep.blocks_remaining} (${rep.approx_time_remaining}). Instant Freeze blocks all agent spending right now.`
          )
        );
      }
    } catch (e) {
      clearEl(body);
      body.appendChild(el("div", "feed-detail", e.message || "Node connection required to preview on-chain sweep."));
    }
  });
  $("close-recover").addEventListener("click", () => $("modal-recover").classList.add("hidden"));

  $("btn-confirm-recover").addEventListener("click", async () => {
    const pass = $("recover-pass").value;
    if (!pass || !currentState) return;
    try {
      await api.executeRecovery(currentState.activeVaultId, pass);
      $("recover-pass").value = "";
      $("modal-recover").classList.add("hidden");
      showToast("Cold recovery close submitted! Awaiting 18-block finality.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Recovery failed");
    }
  });

  // MCP tabs & copy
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

  // Host policy save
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
      showToast("Host policy updated.");
      await refresh();
    } catch (e) {
      showToast(e.message || "Failed to update policy");
    }
  });

  // Paranoid Mode & Master Panic modal
  function updateBunkerHint() {
    const blocks = Number($("b-lock-blocks").value) || 0;
    const hrs = (blocks * 30) / 3600;
    $("b-lock-hint").textContent =
      hrs >= 24 ? `~${(hrs / 24).toFixed(1).replace(/\.0$/, "")} days (30s/block)` : `~${hrs.toFixed(1).replace(/\.0$/, "")} hr (30s/block)`;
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
  $("bunker-presets").querySelectorAll("button").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("b-lock-blocks").value = btn.dataset.blocks;
      updateBunkerHint();
    });
  });

  $("btn-master-panic").addEventListener("click", async () => {
    try {
      const res = await api.triggerMasterPanic();
      showToast(`MASTER PANIC: Froze ${res.frozenVaults.length} agent vault(s) & wiped hot signing sessions.`);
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

  // Node settings modal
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

  // Backup export & restore modal
  function openPassModal(mode) {
    passModalAction = mode;
    $("pass-input").value = "";
    $("pass-vault-id-wrap").classList.toggle("hidden", mode !== "restore");
    $("pass-modal-title").textContent = mode === "restore" ? "Restore Encrypted .no1dbackup" : "Export Encrypted .no1dbackup";
    $("pass-modal-sub").textContent =
      mode === "restore"
        ? "Decrypt and verify all 699-byte openings & receipts from a .no1dbackup archive."
        : "Save a verified Argon2id + XChaCha20-Poly1305 archive containing your latest opening & receipts.";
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

  // Multi-shard switcher + New Shard
  $("vault-select").addEventListener("change", (ev) => refresh(ev.target.value));
  $("btn-new-shard").addEventListener("click", () => {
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
