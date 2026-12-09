"use strict";
/**
 * Minimal dedicated preload for the Cold Recovery Sheet window.
 * Exposes ONLY read-only sheet payload delivery — zero wallet/recovery/backup IPC access.
 */

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld(
  "noidRecoverySheet",
  Object.freeze({
    onData: (cb) => {
      if (typeof cb !== "function") return;
      ipcRenderer.once("recovery-sheet:data", (_ev, data) => cb(data));
    },
  })
);
