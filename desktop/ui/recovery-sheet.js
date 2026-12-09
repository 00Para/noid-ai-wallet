"use strict";

function renderRecoverySheet(data) {
  const qrBox = document.getElementById("qr-deposit");
  while (qrBox.firstChild) qrBox.removeChild(qrBox.firstChild);
  if (data.depositAddress && window.No1dQr && typeof window.No1dQr.renderSvgElement === "function") {
    try {
      qrBox.appendChild(window.No1dQr.renderSvgElement(data.depositAddress, { margin: 2 }));
    } catch {
      const span = document.createElement("span");
      span.textContent = "QR unavailable";
      qrBox.appendChild(span);
    }
  }
  document.getElementById("txt-deposit").textContent = data.depositAddress || "";
  document.getElementById("txt-name").textContent = `${data.label || "Agent Vault"} (${data.vaultId || ""})`;
  document.getElementById("txt-budget").textContent = `${data.periodBudgetNoid || "0"} NOID / period`;
  document.getElementById("txt-reserve").textContent = `${data.reserveFloorNoid || "0"} NOID`;
  document.getElementById("txt-recover-at").textContent = `Block #${Number(data.recoverAt || 0).toLocaleString()} → ${data.recoveryAddress || ""}`;
}

if (window.noidRecoverySheet && window.noidRecoverySheet.onData) {
  window.noidRecoverySheet.onData(renderRecoverySheet);
}

document.getElementById("btn-print").addEventListener("click", () => window.print());
