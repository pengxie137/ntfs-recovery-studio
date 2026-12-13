// D:\recovery\engine\launcher\build-launcher.mjs
// Generates multi-size PNG-in-ICO icon (`ui/studio.ico`), compiles `D:\recovery\NTFSRecoveryStudio.exe`
// using .NET Framework `csc.exe`, writes convenience `.bat`, and creates Desktop shortcuts.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { crc32 } from '../src/validators.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_ROOT = path.resolve(__dirname, '..');
const RECOVERY_ROOT = path.resolve(ENGINE_ROOT, '..');
const ICO_PATH = path.join(ENGINE_ROOT, 'ui', 'studio.ico');
const CS_PATH = path.join(__dirname, 'StudioLauncher.cs');
const EXE_OUT = path.join(ENGINE_ROOT, 'dist', 'NTFSRecoveryStudio.exe');
const BAT_OUT = path.join(ENGINE_ROOT, 'dist', 'Start-NTFSRecoveryStudio.bat');

function makePngChunk(type, data) {
  const b = Buffer.alloc(12 + data.length);
  b.writeUInt32BE(data.length, 0);
  b.write(type, 4, 'latin1');
  data.copy(b, 8);
  b.writeUInt32BE(crc32(b, 4, 8 + data.length), 8 + data.length);
  return b;
}

function renderIconPng(size) {
  // Draw sleek dark rounded square + glowing cyan drive bay + emerald activity LED + recovery arrow
  const rawRows = Buffer.alloc(size * (1 + size * 4));
  const rCorner = size * 0.22;

  for (let y = 0; y < size; y++) {
    const rowOff = y * (1 + size * 4);
    rawRows[rowOff] = 0; // PNG filter 0 (None)
    for (let x = 0; x < size; x++) {
      const px = rowOff + 1 + x * 4;
      // Rounded rect signed distance
      const qx = Math.abs(x + 0.5 - size / 2) - (size / 2 - rCorner - 1);
      const qy = Math.abs(y + 0.5 - size / 2) - (size / 2 - rCorner - 1);
      const dist = Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - rCorner;
      if (dist > 0.7) {
        rawRows.writeUInt32BE(0x00000000, px);
        continue;
      }
      const alpha = dist > -0.7 ? Math.round((0.7 - dist) / 1.4 * 255) : 255;

      const nx = x / size;
      const ny = y / size;

      // Base dark slate gradient
      let r = Math.round(13 + ny * 12);
      let g = Math.round(20 + ny * 18);
      let b = Math.round(36 + ny * 26);

      // Outer subtle cyan border
      if (dist > -2.2) {
        r = 28; g = 115; b = 175;
      }

      // Drive chassis box (0.18..0.82, 0.28..0.72)
      const inDriveOuter = nx >= 0.17 && nx <= 0.83 && ny >= 0.27 && ny <= 0.73;
      const inDriveInner = nx >= 0.22 && nx <= 0.78 && ny >= 0.32 && ny <= 0.68;
      if (inDriveOuter && !inDriveInner) {
        r = 56; g = 189; b = 248; // #38bdf8 sky cyan
      } else if (inDriveInner) {
        r = 10; g = 16; b = 29;
      }

      // Emerald LED dot at (0.31, 0.50)
      const ledDist = Math.hypot(nx - 0.31, ny - 0.50);
      if (ledDist <= 0.065) {
        r = 34; g = 197; b = 94; // #22c55e
      } else if (ledDist <= 0.095) {
        r = Math.min(255, r + 20); g = Math.min(255, g + 80); b = Math.min(255, b + 40);
      }

      // Data track bar (0.44..0.71, 0.47..0.53)
      if (nx >= 0.44 && nx <= 0.71 && ny >= 0.47 && ny <= 0.53) {
        r = 56; g = 189; b = 248;
      }

      rawRows[px] = r;
      rawRows[px + 1] = g;
      rawRows[px + 2] = b;
      rawRows[px + 3] = alpha;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // 8-bit
  ihdr[9] = 6; // RGBA
  const idat = zlib.deflateSync(rawRows, { level: 9 });
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', idat),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function buildIcoFile(sizes = [32, 64, 256]) {
  const pngs = sizes.map((sz) => ({ sz, buf: renderIconPng(sz) }));
  const header = Buffer.alloc(6 + pngs.length * 16);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2); // type 1 = ICO
  header.writeUInt16LE(pngs.length, 4);

  let dataOff = header.length;
  pngs.forEach((p, i) => {
    const e = 6 + i * 16;
    header[e + 0] = p.sz >= 256 ? 0 : p.sz;
    header[e + 1] = p.sz >= 256 ? 0 : p.sz;
    header[e + 2] = 0;
    header[e + 3] = 0;
    header.writeUInt16LE(1, e + 4);
    header.writeUInt16LE(32, e + 6);
    header.writeUInt32LE(p.buf.length, e + 8);
    header.writeUInt32LE(dataOff, e + 12);
    dataOff += p.buf.length;
  });

  return Buffer.concat([header, ...pngs.map((p) => p.buf)]);
}

// 1. Write studio.ico
fs.writeFileSync(ICO_PATH, buildIcoFile([32, 64, 256]));
console.log('Generated icon ->', ICO_PATH);

// 2. Compile NTFSRecoveryStudio.exe with .NET csc.exe
fs.mkdirSync(path.dirname(EXE_OUT), { recursive: true });
const cscExe = path.join(
  process.env.WINDIR || 'C:\\Windows',
  'Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe'
);
if (!fs.existsSync(cscExe)) {
  throw new Error(`csc.exe not found at ${cscExe}`);
}
execFileSync(
  cscExe,
  [
    '/nologo',
    '/optimize+',
    '/target:winexe',
    `/out:${EXE_OUT}`,
    `/win32icon:${ICO_PATH}`,
    '/reference:System.Windows.Forms.dll',
    CS_PATH,
  ],
  { stdio: 'inherit' }
);
console.log('Compiled desktop application ->', EXE_OUT);
fs.writeFileSync(path.join( path.dirname(EXE_OUT), '.node-runtime.path'), process.execPath, 'utf8');

// Optional Desktop shortcut installation when `--install-local` is passed
if (process.argv.includes('--install-local')) {
  const batContent = `@echo off\r\nchcp 65001 >nul\r\nstart "" "${EXE_OUT}" %*\r\n`;
  fs.writeFileSync(BAT_OUT, batContent, 'utf8');

  const userDesk = process.env.USERPROFILE ? path.join(process.env.USERPROFILE, 'Desktop') : null;
  const desktops = [userDesk, 'D:\\Desktop'].filter((d) => d && fs.existsSync(d));
  for (const desk of [...new Set(desktops)]) {
    const lnkPath = path.join(desk, 'NTFS 数据恢复工作台.lnk');
    const ps = `
      $ws = New-Object -ComObject WScript.Shell
      $s = $ws.CreateShortcut('${lnkPath.replace(/'/g, "''")}')
      $s.TargetPath = '${EXE_OUT.replace(/'/g, "''")}'
      $s.WorkingDirectory = '${ENGINE_ROOT.replace(/'/g, "''")}'
      $s.IconLocation = '${EXE_OUT.replace(/'/g, "''")},0'
      $s.Description = 'NTFS 数据恢复工作台 Studio v3.0'
      $s.Save()
    `;
    execFileSync('powershell.exe', ['-NoProfile', '-Command', ps], { windowsHide: true });
    console.log('Created Desktop shortcut ->', lnkPath);
  }
}
