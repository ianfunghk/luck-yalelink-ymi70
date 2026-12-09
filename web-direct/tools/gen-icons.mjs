/**
 * Generate the PWA icons (192 / 512 / maskable / apple-touch) as PNGs.
 *
 * Run:  node tools/gen-icons.mjs   (from web-direct/)
 *
 * Keeps the repo free of binary blobs checked in by hand: the icons are
 * reproducible from this script.  A plain lock glyph on a blue rounded tile,
 * with the maskable variant keeping the glyph inside the 80% safe zone.
 */
import { deflateSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "..", "public", "icons");
mkdirSync(outDir, { recursive: true });

// ---- tiny PNG encoder (no dependencies) -----------------------------------
function crc32(buf) {
  let c, crc = 0xffffffff;
  for (let n = 0; n < buf.length; n++) {
    c = (crc ^ buf[n]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function png(width, height, rgba) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const raw = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (width * 4 + 1)] = 0; // filter none
    rgba.copy(raw, y * (width * 4 + 1) + 1, y * width * 4, (y + 1) * width * 4);
  }
  return Buffer.concat([
    sig,
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

// ---- drawing ---------------------------------------------------------------
const BG = [0x0b, 0x5c, 0xab, 0xff];
const FG = [0xff, 0xff, 0xff, 0xff];

function draw(size, { maskable = false } = {}) {
  const rgba = Buffer.alloc(size * size * 4);
  const cx = size / 2;
  const put = (x, y, c) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    const i = (y * size + x) * 4;
    // alpha blend
    const a = c[3] / 255;
    for (let k = 0; k < 3; k++) rgba[i + k] = Math.round(c[k] * a + rgba[i + k] * (1 - a));
    rgba[i + 3] = Math.min(255, rgba[i + 3] + c[3]);
  };
  const radius = size * 0.22;
  // background: rounded square (full bleed for maskable; rounded for others)
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const inside = maskable
        ? true
        : (() => {
            const dx = Math.max(radius - x, 0, x - (size - 1 - radius));
            const dy = Math.max(radius - y, 0, y - (size - 1 - radius));
            return dx * dx + dy * dy <= radius * radius;
          })();
      if (inside) put(x, y, BG);
    }
  }
  // glyph: a padlock (shackle + body), inside the 80% safe zone for maskable
  const s = size * (maskable ? 0.8 : 1);
  const ox = (size - s) / 2;
  const oy = (size - s) / 2;
  const bodyW = s * 0.52, bodyH = s * 0.36, bodyX = ox + s * 0.24, bodyY = oy + s * 0.44;
  const shW = s * 0.34, shH = s * 0.26, shX = ox + s * 0.33, shY = oy + s * 0.20;
  const thick = s * 0.075;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      // shackle: a ring
      const rx = x - (shX + shW / 2), ry = y - (shY + shH / 2);
      const inRing = (rx * rx) / ((shW / 2) * (shW / 2)) + (ry * ry) / ((shH / 2) * (shH / 2)) <= 1 &&
        (rx * rx) / (((shW / 2 - thick)) ** 2) + (ry * ry) / (((shH / 2 - thick)) ** 2) >= 1;
      if (inRing && y < shY + shH) put(x, y, FG);
      // body: rounded rect
      const bx = Math.max(bodyX - x, 0, x - (bodyX + bodyW));
      const by = Math.max(bodyY - y, 0, y - (bodyY + bodyH));
      const bRad = s * 0.05;
      const inBody = (bx * bx + by * by <= bRad * bRad) || (bx === 0 && by === 0) || (x > bodyX + bRad && x < bodyX + bodyW - bRad && y >= bodyY && y <= bodyY + bodyH) || (y > bodyY + bRad && y < bodyY + bodyH - bRad && x >= bodyX && x <= bodyX + bodyW);
      if (inBody) put(x, y, FG);
      // keyhole
      const kx = x - (ox + s * 0.5), ky = y - (oy + s * 0.60);
      if (kx * kx + ky * ky <= (s * 0.045) ** 2) put(x, y, BG);
    }
  }
  return png(size, size, rgba);
}

for (const [name, size, maskable] of [
  ["icon-192.png", 192, false],
  ["icon-512.png", 512, false],
  ["icon-maskable-512.png", 512, true],
  ["apple-touch-icon.png", 180, false],
]) {
  writeFileSync(join(outDir, name), draw(size, { maskable }));
  console.log("wrote", name);
}
