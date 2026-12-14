import fs from 'fs';
import path from 'path';
import zlib from 'zlib';

const outDir = path.resolve(process.cwd(), 'public/icons');
fs.mkdirSync(outDir, { recursive: true });

// Vector SVGs: Main Dark, Light, and 16x16 high-contrast silhouette
const darkSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none">
  <defs>
    <linearGradient id="bgGrad" x1="16" y1="8" x2="112" y2="120" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#15243A"/>
      <stop offset="100%" stop-color="#080E18"/>
    </linearGradient>
    <linearGradient id="silverRim" x1="16" y1="8" x2="112" y2="120" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#E2EAF4"/>
      <stop offset="48%" stop-color="#8CA1BC"/>
      <stop offset="100%" stop-color="#D4AF37"/>
    </linearGradient>
    <linearGradient id="cyanEye" x1="40" y1="54" x2="88" y2="74" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#20CFFF"/>
      <stop offset="100%" stop-color="#23D69A"/>
    </linearGradient>
  </defs>
  <path d="M64 8L18 25V60C18 89.5 37.6 113.8 64 121C90.4 113.8 110 89.5 110 60V25L64 8Z" fill="url(#bgGrad)" stroke="url(#silverRim)" stroke-width="4.5"/>
  <path d="M64 17L27 31V60C27 83.8 43 103.6 64 110.2C85 103.6 101 83.8 101 60V31L64 17Z" stroke="#20CFFF" stroke-opacity="0.28" stroke-width="1.5"/>
  <!-- Circuit traces -->
  <path d="M35 42H46L52 48M93 42H82L76 48M38 82H49L55 76M90 82H79L73 76" stroke="#20CFFF" stroke-opacity="0.45" stroke-width="1.8" stroke-linecap="round"/>
  <circle cx="35" cy="42" r="2.2" fill="#20CFFF"/>
  <circle cx="93" cy="42" r="2.2" fill="#20CFFF"/>
  <circle cx="38" cy="82" r="2.2" fill="#D4AF37"/>
  <circle cx="90" cy="82" r="2.2" fill="#D4AF37"/>
  <!-- Stylized Sentinel Guardian / Eagle Crest -->
  <path d="M33 48L49 41L64 53L79 41L95 48L84 62L64 49L44 62L33 48Z" fill="#C8D6E8" fill-opacity="0.9"/>
  <path d="M48 34L64 26L80 34L64 44L48 34Z" fill="#D4AF37"/>
  <!-- Central Digital Eye -->
  <path d="M38 66C45.5 55.5 54.5 51 64 51C73.5 51 82.5 55.5 90 66C82.5 76.5 73.5 81 64 81C54.5 81 45.5 76.5 38 66Z" fill="#080E18" stroke="url(#cyanEye)" stroke-width="3"/>
  <circle cx="64" cy="66" r="8.5" fill="#20CFFF"/>
  <circle cx="64" cy="66" r="3.6" fill="#080E18"/>
  <circle cx="66.5" cy="63.5" r="1.4" fill="#F2F6FC"/>
  <!-- Lower X Chevron -->
  <path d="M51 87L64 97L77 87" stroke="#D4AF37" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;

const lightSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none">
  <defs>
    <linearGradient id="bgLight" x1="16" y1="8" x2="112" y2="120" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#F2F6FC"/>
      <stop offset="100%" stop-color="#DCE6F2"/>
    </linearGradient>
    <linearGradient id="navyRim" x1="16" y1="8" x2="112" y2="120" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#101B2B"/>
      <stop offset="100%" stop-color="#1E3554"/>
    </linearGradient>
  </defs>
  <path d="M64 8L18 25V60C18 89.5 37.6 113.8 64 121C90.4 113.8 110 89.5 110 60V25L64 8Z" fill="url(#bgLight)" stroke="url(#navyRim)" stroke-width="4.5"/>
  <path d="M33 48L49 41L64 53L79 41L95 48L84 62L64 49L44 62L33 48Z" fill="#101B2B"/>
  <path d="M48 34L64 26L80 34L64 44L48 34Z" fill="#B88B1E"/>
  <path d="M38 66C45.5 55.5 54.5 51 64 51C73.5 51 82.5 55.5 90 66C82.5 76.5 73.5 81 64 81C54.5 81 45.5 76.5 38 66Z" fill="#101B2B" stroke="#0099C7" stroke-width="3"/>
  <circle cx="64" cy="66" r="8.5" fill="#0099C7"/>
  <circle cx="64" cy="66" r="3.6" fill="#F2F6FC"/>
  <path d="M51 87L64 97L77 87" stroke="#B88B1E" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;

const svg16 = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none">
  <path d="M8 1L2 3.2V7.8C2 11.4 4.5 14.3 8 15.2C11.5 14.3 14 11.4 14 7.8V3.2L8 1Z" fill="#080E18" stroke="#8CA1BC" stroke-width="1.2"/>
  <path d="M4 7.8C5.2 6.2 6.5 5.5 8 5.5C9.5 5.5 10.8 6.2 12 7.8C10.8 9.4 9.5 10.1 8 10.1C6.5 10.1 5.2 9.4 4 7.8Z" fill="#20CFFF"/>
  <circle cx="8" cy="7.8" r="1.4" fill="#080E18"/>
</svg>`;

fs.writeFileSync(path.join(outDir, 'sentinel-x-dark.svg'), darkSvg);
fs.writeFileSync(path.join(outDir, 'sentinel-x-light.svg'), lightSvg);
fs.writeFileSync(path.join(outDir, 'sentinel-x-16.svg'), svg16);

// Pure Node PNG rasterizer with supersampling for crisp 16, 32, 48, 128 PNG icons
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function insideShield(nx, ny, pad) {
  // nx, ny in [0, 1]
  const dx = Math.abs(nx - 0.5) * 2; // 0..1
  const topY = 0.08 + pad;
  const sideX = 0.72 - pad;
  if (ny < topY + dx * 0.14) return false;
  if (dx > sideX) return false;
  if (ny <= 0.48) return true;
  // curved bottom taper to (0.5, 0.94 - pad)
  const t = (ny - 0.48) / (0.46 - pad);
  if (t > 1) return false;
  const maxDx = sideX * Math.pow(1 - t * t, 0.65);
  return dx <= maxDx;
}

function samplePixel(nx, ny) {
  const inOuter = insideShield(nx, ny, 0.0);
  if (!inOuter) return [0, 0, 0, 0];
  const inInner = insideShield(nx, ny, 0.065);
  if (!inInner) {
    // Metallic silver-gold border
    const mix = ny;
    return [
      Math.round(215 - mix * 10),
      Math.round(226 - mix * 50),
      Math.round(240 - mix * 165),
      255,
    ];
  }

  // Eagle crest / guardian wings
  const dx = Math.abs(nx - 0.5);
  if (ny >= 0.22 && ny <= 0.34 && dx <= 0.13 && ny >= 0.22 + dx * 0.4) {
    return [212, 175, 55, 255]; // Gold crest
  }
  if (ny >= 0.33 && ny <= 0.48 && dx >= 0.06 && dx <= 0.27 && ny <= 0.44 + (0.27 - dx) * 0.25 && ny >= 0.34 + (dx - 0.06) * 0.35) {
    return [190, 208, 228, 255]; // Silver wings
  }

  // Central digital eye
  const ey = (ny - 0.54) / 0.115;
  const ex = (nx - 0.5) / 0.22;
  const eyeShape = Math.abs(ey) - (1 - ex * ex);
  if (ex * ex <= 1 && eyeShape <= 0) {
    const dist = Math.hypot(nx - 0.5, ny - 0.54);
    if (dist < 0.035) return [8, 14, 24, 255]; // Pupil
    if (dist < 0.078) return [32, 207, 255, 255]; // Electric cyan iris
    if (eyeShape > -0.22) return [32, 207, 255, 255]; // Eye outline
    return [10, 18, 30, 255];
  }

  // Lower X chevron
  if (ny >= 0.70 && ny <= 0.80) {
    const targetY = 0.78 - dx * 0.45;
    if (Math.abs(ny - targetY) < 0.022 && dx <= 0.14) {
      return [212, 175, 55, 255];
    }
  }

  // Deep navy shield interior with subtle radial vignette
  const v = 1 - Math.hypot(nx - 0.5, ny - 0.5) * 0.5;
  return [Math.round(14 * v + 6), Math.round(28 * v + 8), Math.round(48 * v + 14), 255];
}

function renderPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const ss = 4; // 4x4 supersampling
  for (let y = 0; y < size; y++) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0;
    for (let x = 0; x < size; x++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const [pr, pg, pb, pa] = samplePixel((x + (sx + 0.5) / ss) / size, (y + (sy + 0.5) / ss) / size);
          r += pr * (pa / 255);
          g += pg * (pa / 255);
          b += pb * (pa / 255);
          a += pa;
        }
      }
      const n = ss * ss;
      const alpha = Math.round(a / n);
      const idx = rowStart + 1 + x * 4;
      if (alpha > 0) {
        const w = a / 255;
        raw[idx] = Math.min(255, Math.round(r / w));
        raw[idx + 1] = Math.min(255, Math.round(g / w));
        raw[idx + 2] = Math.min(255, Math.round(b / w));
        raw[idx + 3] = alpha;
      }
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const idat = zlib.deflateSync(raw);
  return Buffer.concat([sig, makeChunk('IHDR', ihdr), makeChunk('IDAT', idat), makeChunk('IEND', Buffer.alloc(0))]);
}

for (const size of [16, 32, 48, 128]) {
  fs.writeFileSync(path.join(outDir, `icon-${size}.png`), renderPng(size));
}
console.log('Generated SVG & PNG icons (16, 32, 48, 128) in public/icons');
