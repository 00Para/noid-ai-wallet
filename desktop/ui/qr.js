"use strict";
/**
 * Zero-dependency pure-JS ISO/IEC 18004 QR Code encoder (Model 2, Byte mode, Error Correction Level M, Versions 1–10).
 *
 * Capacity: up to 213 UTF-8 bytes (ETH 0x addresses: 42 B, Solana Base58: 44 B, Parano1d bech32m: ~60-100 B, short URIs).
 * CSP-safe: ZERO inline `style=` attributes, ZERO `innerHTML`, ZERO `<script>`, ZERO external dependencies.
 * Dual-loaded by Node (`require`) and browser (`globalThis.No1dQr`).
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.No1dQr = api;
})(typeof globalThis !== "undefined" ? globalThis : typeof self !== "undefined" ? self : this, function () {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const MAX_BYTES = 213;
  const EC_LEVEL_M_FORMAT_BITS = 0; // ISO/IEC 18004 Table 12: L=01, M=00, Q=11, H=10
  const FORMAT_MASK = 0x5412;
  const FORMAT_POLY = 0x537; // BCH(15,5): x^10 + x^8 + x^5 + x^4 + x^2 + x + 1
  const VERSION_POLY = 0x1f25; // BCH(18,6): x^12 + x^11 + x^10 + x^9 + x^8 + x^5 + x^2 + 1

  // ISO/IEC 18004 Table 9 (Error Correction Level M, Versions 1..10) & Table E.1 (Alignment pattern positions).
  const VERSION_TABLE = Object.freeze([
    null, // 1-indexed
    Object.freeze({ version: 1, size: 21, totalCodewords: 26, ecPerBlock: 10, g1Blocks: 1, g1Data: 16, g2Blocks: 0, g2Data: 0, align: Object.freeze([]), countBits: 8, maxBytes: 14 }),
    Object.freeze({ version: 2, size: 25, totalCodewords: 44, ecPerBlock: 16, g1Blocks: 1, g1Data: 28, g2Blocks: 0, g2Data: 0, align: Object.freeze([6, 18]), countBits: 8, maxBytes: 26 }),
    Object.freeze({ version: 3, size: 29, totalCodewords: 70, ecPerBlock: 26, g1Blocks: 1, g1Data: 44, g2Blocks: 0, g2Data: 0, align: Object.freeze([6, 22]), countBits: 8, maxBytes: 42 }),
    Object.freeze({ version: 4, size: 33, totalCodewords: 100, ecPerBlock: 18, g1Blocks: 2, g1Data: 32, g2Blocks: 0, g2Data: 0, align: Object.freeze([6, 26]), countBits: 8, maxBytes: 62 }),
    Object.freeze({ version: 5, size: 37, totalCodewords: 134, ecPerBlock: 24, g1Blocks: 2, g1Data: 43, g2Blocks: 0, g2Data: 0, align: Object.freeze([6, 30]), countBits: 8, maxBytes: 84 }),
    Object.freeze({ version: 6, size: 41, totalCodewords: 172, ecPerBlock: 16, g1Blocks: 4, g1Data: 27, g2Blocks: 0, g2Data: 0, align: Object.freeze([6, 34]), countBits: 8, maxBytes: 106 }),
    Object.freeze({ version: 7, size: 45, totalCodewords: 196, ecPerBlock: 18, g1Blocks: 4, g1Data: 31, g2Blocks: 0, g2Data: 0, align: Object.freeze([6, 22, 38]), countBits: 8, maxBytes: 122 }),
    Object.freeze({ version: 8, size: 49, totalCodewords: 242, ecPerBlock: 22, g1Blocks: 2, g1Data: 38, g2Blocks: 2, g2Data: 39, align: Object.freeze([6, 24, 42]), countBits: 8, maxBytes: 152 }),
    Object.freeze({ version: 9, size: 53, totalCodewords: 292, ecPerBlock: 22, g1Blocks: 3, g1Data: 36, g2Blocks: 2, g2Data: 37, align: Object.freeze([6, 26, 46]), countBits: 8, maxBytes: 180 }),
    Object.freeze({ version: 10, size: 57, totalCodewords: 346, ecPerBlock: 26, g1Blocks: 4, g1Data: 43, g2Blocks: 1, g2Data: 44, align: Object.freeze([6, 28, 50]), countBits: 16, maxBytes: 213 }),
  ]);

  // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGaloisField() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  // Cached Reed-Solomon generator polynomials: g(x) = prod_{i=0}^{deg-1} (x - alpha^i), highest-degree first.
  const RS_GEN_CACHE = Object.create(null);
  function rsGeneratorPoly(degree) {
    if (RS_GEN_CACHE[degree]) return RS_GEN_CACHE[degree];
    let poly = new Uint8Array([1]);
    for (let i = 0; i < degree; i++) {
      const root = GF_EXP[i];
      const next = new Uint8Array(poly.length + 1);
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], root);
      }
      poly = next;
    }
    RS_GEN_CACHE[degree] = poly;
    return poly;
  }

  /** Compute `ecCount` Reed-Solomon error-correction bytes for `data` over GF(256) with poly 0x11d. */
  function rsComputeRemainder(data, ecCount) {
    const gen = rsGeneratorPoly(ecCount);
    const rem = new Uint8Array(ecCount);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      for (let j = 0; j < ecCount - 1; j++) rem[j] = rem[j + 1];
      rem[ecCount - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < ecCount; j++) {
          rem[j] ^= gfMul(gen[j + 1], factor);
        }
      }
    }
    return rem;
  }

  /** Pure-JS UTF-8 encoder (works in browsers, Node, and minimal VM sandboxes without TextEncoder/Buffer). */
  function utf8Bytes(str) {
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let cp = str.charCodeAt(i);
      if (cp < 0x80) {
        out.push(cp);
      } else if (cp < 0x800) {
        out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
      } else if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < str.length) {
        const lo = str.charCodeAt(i + 1);
        if (lo >= 0xdc00 && lo <= 0xdfff) {
          cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
          i += 1;
          out.push(
            0xf0 | (cp >> 18),
            0x80 | ((cp >> 12) & 0x3f),
            0x80 | ((cp >> 6) & 0x3f),
            0x80 | (cp & 0x3f),
          );
        } else {
          out.push(0xef, 0xbf, 0xbd);
        }
      } else if (cp >= 0xd800 && cp <= 0xdfff) {
        out.push(0xef, 0xbf, 0xbd);
      } else {
        out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  /** Compute 15-bit BCH(15,5) format information masked with 0x5412 for Level M and mask 0..7. */
  function formatInfoBits(mask) {
    const data = (EC_LEVEL_M_FORMAT_BITS << 3) | (mask & 7);
    let rem = data;
    for (let i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >>> 9) * FORMAT_POLY);
    }
    return (((data << 10) | rem) ^ FORMAT_MASK) & 0x7fff;
  }

  /** Compute 18-bit BCH(18,6) version information for Version 7..10. */
  function versionInfoBits(version) {
    let rem = version;
    for (let i = 0; i < 12; i++) {
      rem = (rem << 1) ^ ((rem >>> 11) * VERSION_POLY);
    }
    return ((version << 12) | rem) & 0x3ffff;
  }

  /** Choose smallest version 1..10 fitting `byteLen` in Byte mode at EC Level M. */
  function chooseVersion(byteLen) {
    for (let v = 1; v <= 10; v++) {
      if (byteLen <= VERSION_TABLE[v].maxBytes) return VERSION_TABLE[v];
    }
    return null;
  }

  /** Build padded data codewords for Byte mode and interleave data + RS error-correction codewords. */
  function encodeCodewords(bytes, spec) {
    const totalDataCodewords = spec.g1Blocks * spec.g1Data + spec.g2Blocks * spec.g2Data;
    const dataBitCap = totalDataCodewords * 8;
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };

    // Byte mode indicator (0100), character count indicator (8 or 16 bits), payload bytes.
    pushBits(0b0100, 4);
    pushBits(bytes.length, spec.countBits);
    for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);

    // Terminator (up to 4 zero bits) and pad to byte boundary.
    const termLen = Math.min(4, dataBitCap - bits.length);
    for (let i = 0; i < termLen; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    const dataCodewords = new Uint8Array(totalDataCodewords);
    const byteCount = bits.length >>> 3;
    for (let i = 0; i < byteCount; i++) {
      let b = 0;
      for (let k = 0; k < 8; k++) b = (b << 1) | bits[i * 8 + k];
      dataCodewords[i] = b;
    }

    // Pad codewords alternating 0xEC and 0x11.
    let padToggle = 0;
    for (let i = byteCount; i < totalDataCodewords; i++) {
      dataCodewords[i] = padToggle === 0 ? 0xec : 0x11;
      padToggle ^= 1;
    }

    // Split into Group 1 and Group 2 blocks and compute RS EC bytes per block.
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    for (let b = 0; b < spec.g1Blocks; b++) {
      const slice = dataCodewords.subarray(offset, offset + spec.g1Data);
      offset += spec.g1Data;
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeRemainder(slice, spec.ecPerBlock));
    }
    for (let b = 0; b < spec.g2Blocks; b++) {
      const slice = dataCodewords.subarray(offset, offset + spec.g2Data);
      offset += spec.g2Data;
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeRemainder(slice, spec.ecPerBlock));
    }

    // Interleave data codewords, then interleave EC codewords.
    const all = new Uint8Array(spec.totalCodewords);
    let outIdx = 0;
    const maxDataLen = spec.g2Blocks > 0 ? spec.g2Data : spec.g1Data;
    for (let i = 0; i < maxDataLen; i++) {
      for (let b = 0; b < dataBlocks.length; b++) {
        if (i < dataBlocks[b].length) all[outIdx++] = dataBlocks[b][i];
      }
    }
    for (let i = 0; i < spec.ecPerBlock; i++) {
      for (let b = 0; b < ecBlocks.length; b++) {
        all[outIdx++] = ecBlocks[b][i];
      }
    }
    return all;
  }

  function drawFormatInfo(modules, isFunction, size, mask) {
    const bits = formatInfoBits(mask);
    const setF = (r, c, dark) => {
      const idx = r * size + c;
      modules[idx] = dark ? 1 : 0;
      isFunction[idx] = 1;
    };

    // Copy 1 (around top-left finder)
    for (let i = 0; i <= 5; i++) setF(i, 8, ((bits >>> i) & 1) !== 0);
    setF(7, 8, ((bits >>> 6) & 1) !== 0);
    setF(8, 8, ((bits >>> 7) & 1) !== 0);
    setF(8, 7, ((bits >>> 8) & 1) !== 0);
    for (let i = 9; i < 15; i++) setF(8, 14 - i, ((bits >>> i) & 1) !== 0);

    // Copy 2 (top-right and bottom-left)
    for (let i = 0; i < 8; i++) setF(8, size - 1 - i, ((bits >>> i) & 1) !== 0);
    for (let i = 8; i < 15; i++) setF(size - 15 + i, 8, ((bits >>> i) & 1) !== 0);
  }

  function buildFunctionPatterns(spec) {
    const size = spec.size;
    const modules = new Uint8Array(size * size);
    const isFunction = new Uint8Array(size * size);
    const setF = (r, c, dark) => {
      const idx = r * size + c;
      modules[idx] = dark ? 1 : 0;
      isFunction[idx] = 1;
    };

    // Timing patterns (row 6 and col 6)
    for (let i = 0; i < size; i++) {
      setF(6, i, (i & 1) === 0);
      setF(i, 6, (i & 1) === 0);
    }

    // Three finder patterns + 1-module white separators
    const finderCenters = [
      [3, 3],
      [3, size - 4],
      [size - 4, 3],
    ];
    for (let f = 0; f < finderCenters.length; f++) {
      const cr = finderCenters[f][0];
      const cc = finderCenters[f][1];
      for (let dr = -4; dr <= 4; dr++) {
        const r = cr + dr;
        if (r < 0 || r >= size) continue;
        for (let dc = -4; dc <= 4; dc++) {
          const c = cc + dc;
          if (c < 0 || c >= size) continue;
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setF(r, c, dist !== 2 && dist !== 4);
        }
      }
    }

    // Alignment patterns (Versions 2..10), skipping the 3 corners overlapping finders
    const align = spec.align;
    if (align.length > 0) {
      const last = align[align.length - 1];
      for (let i = 0; i < align.length; i++) {
        for (let j = 0; j < align.length; j++) {
          const cr = align[i];
          const cc = align[j];
          if ((cr === 6 && cc === 6) || (cr === 6 && cc === last) || (cr === last && cc === 6)) continue;
          for (let dr = -2; dr <= 2; dr++) {
            for (let dc = -2; dc <= 2; dc++) {
              setF(cr + dr, cc + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
            }
          }
        }
      }
    }

    // Dark module at (4*V + 9, 8)
    setF(4 * spec.version + 9, 8, true);

    // Reserve format information areas (placeholder mask 0; overwritten during mask evaluation)
    drawFormatInfo(modules, isFunction, size, 0);

    // Version information (Versions 7..10): two 3x6 blocks
    if (spec.version >= 7) {
      const vBits = versionInfoBits(spec.version);
      for (let i = 0; i < 18; i++) {
        const dark = ((vBits >>> i) & 1) !== 0;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setF(a, b, dark); // bottom-left
        setF(b, a, dark); // top-right
      }
    }

    return { modules, isFunction };
  }

  function placeDataCodewords(modules, isFunction, size, codewords) {
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    let upward = true;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5; // skip vertical timing column
      for (let step = 0; step < size; step++) {
        const r = upward ? size - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = right - dx;
          const idx = r * size + c;
          if (isFunction[idx]) continue;
          let dark = 0;
          if (bitIdx < totalBits) {
            dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          }
          bitIdx += 1;
          modules[idx] = dark;
        }
      }
      upward = !upward;
    }
  }

  function maskBit(mask, r, c) {
    switch (mask) {
      case 0: return ((r + c) & 1) === 0;
      case 1: return (r & 1) === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (((r >> 1) + Math.floor(c / 3)) & 1) === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return ((((r * c) % 2) + ((r * c) % 3)) & 1) === 0;
      case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0;
      default: return false;
    }
  }

  function applyMask(baseModules, isFunction, size, mask) {
    const out = new Uint8Array(baseModules);
    for (let r = 0; r < size; r++) {
      const rowOff = r * size;
      for (let c = 0; c < size; c++) {
        const idx = rowOff + c;
        if (!isFunction[idx] && maskBit(mask, r, c)) {
          out[idx] ^= 1;
        }
      }
    }
    drawFormatInfo(out, isFunction, size, mask);
    return out;
  }

  // ISO/IEC 18004 Table 11 penalty rules N1..N4
  function computePenalty(modules, size) {
    let penalty = 0;

    // N1 (runs >= 5 in rows and columns) + N3 (10111010000 or 00001011101 in rows and columns)
    for (let r = 0; r < size; r++) {
      const rowOff = r * size;
      let runColor = modules[rowOff];
      let runLen = 1;
      for (let c = 1; c < size; c++) {
        const v = modules[rowOff + c];
        if (v === runColor) {
          runLen += 1;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runColor = v;
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);

      for (let c = 0; c <= size - 11; c++) {
        const p = rowOff + c;
        if (
          (modules[p] === 1 && modules[p + 1] === 0 && modules[p + 2] === 1 && modules[p + 3] === 1 && modules[p + 4] === 1 && modules[p + 5] === 0 && modules[p + 6] === 1 && modules[p + 7] === 0 && modules[p + 8] === 0 && modules[p + 9] === 0 && modules[p + 10] === 0) ||
          (modules[p] === 0 && modules[p + 1] === 0 && modules[p + 2] === 0 && modules[p + 3] === 0 && modules[p + 4] === 1 && modules[p + 5] === 0 && modules[p + 6] === 1 && modules[p + 7] === 1 && modules[p + 8] === 1 && modules[p + 9] === 0 && modules[p + 10] === 1)
        ) {
          penalty += 40;
        }
      }
    }

    for (let c = 0; c < size; c++) {
      let runColor = modules[c];
      let runLen = 1;
      for (let r = 1; r < size; r++) {
        const v = modules[r * size + c];
        if (v === runColor) {
          runLen += 1;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runColor = v;
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);

      for (let r = 0; r <= size - 11; r++) {
        const m0 = modules[r * size + c];
        const m1 = modules[(r + 1) * size + c];
        const m2 = modules[(r + 2) * size + c];
        const m3 = modules[(r + 3) * size + c];
        const m4 = modules[(r + 4) * size + c];
        const m5 = modules[(r + 5) * size + c];
        const m6 = modules[(r + 6) * size + c];
        const m7 = modules[(r + 7) * size + c];
        const m8 = modules[(r + 8) * size + c];
        const m9 = modules[(r + 9) * size + c];
        const m10 = modules[(r + 10) * size + c];
        if (
          (m0 === 1 && m1 === 0 && m2 === 1 && m3 === 1 && m4 === 1 && m5 === 0 && m6 === 1 && m7 === 0 && m8 === 0 && m9 === 0 && m10 === 0) ||
          (m0 === 0 && m1 === 0 && m2 === 0 && m3 === 0 && m4 === 1 && m5 === 0 && m6 === 1 && m7 === 1 && m8 === 1 && m9 === 0 && m10 === 1)
        ) {
          penalty += 40;
        }
      }
    }

    // N2: 2x2 blocks of identical color
    for (let r = 0; r < size - 1; r++) {
      const rowOff = r * size;
      const nextOff = rowOff + size;
      for (let c = 0; c < size - 1; c++) {
        const v = modules[rowOff + c];
        if (v === modules[rowOff + c + 1] && v === modules[nextOff + c] && v === modules[nextOff + c + 1]) {
          penalty += 3;
        }
      }
    }

    // N4: dark/light balance deviation in 5% increments from 50%
    let dark = 0;
    const total = size * size;
    for (let i = 0; i < total; i++) dark += modules[i];
    const diff = Math.abs(dark * 20 - total * 10);
    const k = Math.max(0, Math.floor((diff + total - 1) / total) - 1);
    penalty += k * 10;

    return penalty;
  }

  /**
   * Encode `text` into an ISO/IEC 18004 QR Code matrix (Byte mode, EC Level M, Versions 1–10).
   * Rejects non-string, empty string, ASCII control characters (< 0x20 or 0x7f), or UTF-8 > 213 bytes.
   * Never trims `text`.
   * @param {string} text
   * @returns {{ version: number, size: number, modules: Uint8Array }}
   */
  function encodeMatrix(text) {
    if (typeof text !== "string") throw new TypeError("QR payload must be a string");
    if (text.length === 0) throw new RangeError("QR payload must not be empty");
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code < 0x20 || code === 0x7f) {
        throw new RangeError("QR payload must not contain ASCII control characters");
      }
    }
    const bytes = utf8Bytes(text);
    if (bytes.length === 0 || bytes.length > MAX_BYTES) {
      throw new RangeError(`QR payload exceeds maximum length of ${MAX_BYTES} UTF-8 bytes`);
    }
    const spec = chooseVersion(bytes.length);
    if (!spec) {
      throw new RangeError(`QR payload exceeds maximum length of ${MAX_BYTES} UTF-8 bytes`);
    }

    const codewords = encodeCodewords(bytes, spec);
    const { modules: baseModules, isFunction } = buildFunctionPatterns(spec);
    placeDataCodewords(baseModules, isFunction, spec.size, codewords);

    let bestModules = null;
    let bestPenalty = Infinity;
    for (let mask = 0; mask < 8; mask++) {
      const candidate = applyMask(baseModules, isFunction, spec.size, mask);
      const p = computePenalty(candidate, spec.size);
      if (p < bestPenalty) {
        bestPenalty = p;
        bestModules = candidate;
      }
    }

    return {
      version: spec.version,
      size: spec.size,
      modules: bestModules,
    };
  }

  function sanitizeLabel(opts) {
    const raw = opts && typeof opts.label === "string"
      ? opts.label
      : opts && typeof opts.ariaLabel === "string"
        ? opts.ariaLabel
        : "QR code";
    const clean = raw.replace(/[\x00-\x1f\x7f]/g, "").trim();
    return clean.length > 0 ? clean : "QR code";
  }

  function resolveMargin(opts) {
    if (opts && opts.margin !== undefined) {
      if (Number.isInteger(opts.margin) && opts.margin >= 0 && opts.margin <= 16) return opts.margin;
    }
    return 4;
  }

  function buildPathData(modules, size, margin) {
    const parts = [];
    for (let r = 0; r < size; r++) {
      const rowOff = r * size;
      const y = r + margin;
      let c = 0;
      while (c < size) {
        if (modules[rowOff + c] === 1) {
          const start = c;
          while (c < size && modules[rowOff + c] === 1) c += 1;
          const run = c - start;
          parts.push(`M${start + margin} ${y}h${run}v1h-${run}z`);
        } else {
          c += 1;
        }
      }
    }
    return parts.join("");
  }

  function escapeXmlAttr(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  /**
   * Build a CSP-safe SVG DOM element using `doc.createElementNS` (zero `innerHTML`, zero `style` attributes).
   * Accepts `(doc, text, opts)` or browser shorthand `(text, opts)` (using `globalThis.document`).
   * Returns `null` on invalid input.
   * @param {Document|string} docOrText
   * @param {string|{ margin?: number, label?: string, ariaLabel?: string }} [textOrOpts]
   * @param {{ margin?: number, label?: string, ariaLabel?: string }} [maybeOpts]
   * @returns {SVGSVGElement|null}
   */
  function renderSvgElement(docOrText, textOrOpts, maybeOpts) {
    let doc;
    let text;
    let opts;
    if (typeof docOrText === "string") {
      doc = typeof document !== "undefined" ? document : null;
      text = docOrText;
      opts = textOrOpts || {};
    } else {
      doc = docOrText;
      text = textOrOpts;
      opts = maybeOpts || {};
    }
    if (!doc || typeof doc.createElementNS !== "function") return null;
    let m;
    try {
      m = encodeMatrix(text);
    } catch {
      return null;
    }
    const margin = resolveMargin(opts);
    const total = m.size + margin * 2;
    const label = sanitizeLabel(opts);
    const d = buildPathData(m.modules, m.size, margin);

    const svg = doc.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "qr-svg");
    svg.setAttribute("viewBox", `0 0 ${total} ${total}`);
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", label);
    svg.setAttribute("shape-rendering", "crispEdges");

    const bg = doc.createElementNS(SVG_NS, "rect");
    bg.setAttribute("class", "qr-bg");
    bg.setAttribute("x", "0");
    bg.setAttribute("y", "0");
    bg.setAttribute("width", String(total));
    bg.setAttribute("height", String(total));
    svg.appendChild(bg);

    const fg = doc.createElementNS(SVG_NS, "path");
    fg.setAttribute("class", "qr-fg");
    fg.setAttribute("d", d);
    svg.appendChild(fg);

    return svg;
  }

  /**
   * Render pure, XML-escaped `<svg ...>` markup with zero `style=` attributes, zero `<script>`, and zero event handlers.
   * Returns `null` on invalid input.
   * @param {string} text
   * @param {{ margin?: number, label?: string, ariaLabel?: string }} [opts]
   * @returns {string|null}
   */
  function renderSvgMarkup(text, opts = {}) {
    let m;
    try {
      m = encodeMatrix(text);
    } catch {
      return null;
    }
    const margin = resolveMargin(opts);
    const total = m.size + margin * 2;
    const label = escapeXmlAttr(sanitizeLabel(opts));
    const d = buildPathData(m.modules, m.size, margin);
    return (
      `<svg xmlns="${SVG_NS}" class="qr-svg" viewBox="0 0 ${total} ${total}" role="img" aria-label="${label}" shape-rendering="crispEdges">` +
      `<rect class="qr-bg" x="0" y="0" width="${total}" height="${total}"/>` +
      `<path class="qr-fg" d="${d}"/>` +
      `</svg>`
    );
  }

  return Object.freeze({
    MAX_BYTES,
    VERSION_TABLE,
    encodeMatrix,
    renderSvgElement,
    renderSvgMarkup,
  });
});
