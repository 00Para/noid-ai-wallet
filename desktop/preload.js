"use strict";
/**
 * Strict Electron preload bridge — exposes ONLY narrow, typed IPC methods to the renderer.
 * Renderer has contextIsolation=true, sandbox=true, nodeIntegration=false.
 */

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("noidWallet", Object.freeze({
  getState: (vaultId) => ipcRenderer.invoke("wallet:get-state", vaultId || null),
  createVault: (req) => ipcRenderer.invoke("wallet:create-vault", req),
  setFreeze: (vaultId, freeze) => ipcRenderer.invoke("wallet:set-freeze", { vaultId, freeze: Boolean(freeze) }),
  updatePolicy: (vaultId, policy) => ipcRenderer.invoke("wallet:update-policy", { vaultId, policy }),
  previewRecovery: (vaultId) => ipcRenderer.invoke("wallet:preview-recovery", vaultId),
  executeRecovery: (vaultId, passphrase) => ipcRenderer.invoke("wallet:execute-recovery", { vaultId, passphrase }),
  saveSettings: (settings) => ipcRenderer.invoke("wallet:save-settings", settings),
  decideApproval: (ticketId, approve) => ipcRenderer.invoke("wallet:decide-approval", { ticketId, approve: Boolean(approve) }),
  exportBackupDialog: (vaultId, passphrase) => ipcRenderer.invoke("wallet:export-backup", { vaultId, passphrase }),
  restoreBackupDialog: (vaultId, passphrase) => ipcRenderer.invoke("wallet:restore-backup", { vaultId, passphrase }),
  copyText: (text) => ipcRenderer.invoke("wallet:copy-text", String(text || "")),
  openRecoverySheet: (vaultId) => ipcRenderer.invoke("wallet:open-recovery-sheet", String(vaultId || "")),
  triggerMasterPanic: () => ipcRenderer.invoke("wallet:master-panic"),
  createParanoidBunker: (req) => ipcRenderer.invoke("wallet:create-bunker", req),
  previewBunkerUnlock: (bunkerId) => ipcRenderer.invoke("wallet:preview-bunker-unlock", String(bunkerId || "")),
  createEscrow: (req) => ipcRenderer.invoke("wallet:create-escrow", req),
  createSubscription: (req) => ipcRenderer.invoke("wallet:create-sub", req),
  saveAlerts: (cfg) => ipcRenderer.invoke("wallet:save-alerts", cfg),
  sendTestAlert: () => ipcRenderer.invoke("wallet:test-alert"),
  executeEscrowColdRefund: (vaultId, escrowId, passphrase) =>
    ipcRenderer.invoke("wallet:escrow-cold-refund", { vaultId, escrowId, passphrase }),
  executeSubscriptionColdCancel: (vaultId, subId, passphrase) =>
    ipcRenderer.invoke("wallet:sub-cold-cancel", { vaultId, subId, passphrase }),
  executeBunkerUnlock: (bunkerId, vaultId, passphrase) =>
    ipcRenderer.invoke("wallet:bunker-unlock", { bunkerId, vaultId, passphrase }),
  simulateAttack: (vaultId, triggerTripwire = false) =>
    ipcRenderer.invoke("wallet:simulate-attack", { vaultId, triggerTripwire: Boolean(triggerTripwire) }),
  installMcpClient: (clientKey) => ipcRenderer.invoke("wallet:install-mcp", String(clientKey || "")),
}));
