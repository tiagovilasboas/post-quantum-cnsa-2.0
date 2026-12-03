// Themes the README cover engraving for GitHub's light and dark pages, at desktop and phone size.
//
//   npm --prefix docs/art/generator run cover
//
// docs/art/cover/source.webp is the master: black ink and one clay accent on white paper.
// Each pixel is split into an ink amount and an accent amount, and both are repainted on the
// page colour, so the two themes are the same drawing and the background matches the page.

import { copyFileSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BARE } from './pen/theme.js';

const cover = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'cover');
// Measured terracotta accent in source.webp (defaults match #D97757 / [217, 119, 87] adjusted for WebP).
const PAINTED = [217, 119, 87].map((v) => v / 255);
const CLAY = '#d97757';
const CUTS = { '': 1800, '-phone': 900 };
const QUALITY = 82;

const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
const row = (...v) => v.map((n) => n.toFixed(4)).join(' ');

function readWebpDimensions(filePath) {
  const buf = readFileSync(filePath);
  const chunk = buf.toString('ascii', 12, 16);
  if (chunk === 'VP8X') {
    const w = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
    const h = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    return [w, h];
  }
  if (chunk === 'VP8 ') {
    return [buf.readUInt16LE(26) & 0x3fff, buf.readUInt16LE(28) & 0x3fff];
  }
  if (chunk === 'VP8L') {
    const bits = buf.readUInt32LE(21);
    return [(bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1];
  }
  return [2752, 1536];
}

const FLOOR = 0.02;
function split() {
  const span = PAINTED[0] - PAINTED[2];
  const lift = (1 - PAINTED[0]) / span;
  const gain = 1.08 / span;
  const keep = 1 - FLOOR;
  return `<feColorMatrix type="matrix" values="${row(-(1 + lift) / keep, 0, lift / keep, 0, 1)} ${row(gain, 0, -gain, 0, -FLOOR)} 0 0 0 0 0 0 0 0 1 0"/>`;
}

function paint({ paper, ink }) {
  const [bg, fg, acc] = [rgb(paper), rgb(ink), rgb(CLAY)];
  const rows = [0, 1, 2].map((c) => row(fg[c] - bg[c], acc[c] - bg[c], 0, 0, bg[c]));
  return `<feColorMatrix type="matrix" values="${rows.join(' ')} 0 0 0 1 0"/>`;
}

function themed(theme, W, H) {
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}">`,
    `<filter id="f" x="0" y="0" width="100%" height="100%" color-interpolation-filters="sRGB">${split()}${paint(theme)}</filter>`,
    `<rect width="${W}" height="${H}" fill="${theme.paper}"/>`,
    `<image width="${W}" height="${H}" href="source.webp" filter="url(#f)"/>`,
    '</svg>',
  ].join('');
}

function build() {
  const sourcePath = join(cover, 'source.webp');
  const [W, H] = readWebpDimensions(sourcePath);
  const work = mkdtempSync(join(tmpdir(), 'cover-'));
  try {
    copyFileSync(sourcePath, join(work, 'source.webp'));
    for (const name of ['light', 'dark']) {
      const svg = join(work, `${name}.svg`);
      const png = join(work, `${name}.png`);
      writeFileSync(svg, themed(BARE[name], W, H));
      execFileSync('rsvg-convert', ['-o', png, svg]);
      for (const [suffix, width] of Object.entries(CUTS)) {
        const out = join(cover, `cover${suffix}-${name}.webp`);
        execFileSync('cwebp', ['-quiet', '-q', String(QUALITY), '-m', '6', '-sharp_yuv', '-resize', String(width), '0', png, '-o', out]);
        console.log(`${(statSync(out).size / 1024).toFixed(1).padStart(6)} KB  cover/cover${suffix}-${name}.webp (${W}x${H} -> ${width}w)`);
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

build();
