"use strict";
// Single source of truth lives in `mcp/lib/winacl.js` (bundled as `mcp-lib/winacl.js` inside Electron asar).
function isPackagedRuntime() {
  if (process.resourcesPath && !process.defaultApp) return true;
  try {
    const electron = require("electron");
    if (electron && electron.app && electron.app.isPackaged) return true;
  } catch {
    // plain Node runtime (unit tests)
  }
  return false;
}

try {
  module.exports = require("../mcp-lib/winacl");
} catch (err) {
  if (
    err &&
    err.code === "MODULE_NOT_FOUND" &&
    typeof err.message === "string" &&
    err.message.includes("../mcp-lib/winacl") &&
    !isPackagedRuntime()
  ) {
    module.exports = require("../../mcp/lib/winacl");
  } else {
    throw err;
  }
}
