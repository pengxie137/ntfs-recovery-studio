// D:\recovery\engine\src\validators.mjs
// Deep structural file-format validators (PE, PNG+CRC32+IEND trim, JPEG+EOI trim, GIF,
// ZIP/ZIP64 EOCD+CD, PDF, SQLite3, 7z, RAR, WAV, MP4, ICO/CUR, BMP, TTF/OTF, OLE2, regf, MDMP,
// UTF-8/UTF-16/GBK text & JSON/ipynb) + Provenance Confidence Grader (Grades A/B/C/D).

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(buf, start = 0, end = buf.length) {
  let c = 0xffffffff;
  for (let i = start; i < end; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

const PE_MACHINES = new Set([
  0x0000, 0x014c, 0x8664, 0xaa64, 0x01c0, 0x01c4, 0x0200, 0x0166, 0x5032, 0x5064, 0x5128,
]);

export function checkPe(buf) {
  if (buf.length < 0x58 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    return { ok: false, kind: 'pe', why: 'no-mz' };
  }
  const lfanew = buf.readUInt32LE(0x3c);
  if (lfanew < 0x40 || lfanew + 26 > buf.length) {
    return { ok: false, kind: 'pe', why: `bad-lfanew:${lfanew}` };
  }
  if (buf.readUInt32LE(lfanew) !== 0x00004550) {
    return { ok: false, kind: 'pe', why: 'no-pe-sig' };
  }
  const machine = buf.readUInt16LE(lfanew + 4);
  if (!PE_MACHINES.has(machine)) {
    return { ok: false, kind: 'pe', why: `bad-machine:0x${machine.toString(16)}` };
  }
  const numSections = buf.readUInt16LE(lfanew + 6);
  const optSize = buf.readUInt16LE(lfanew + 20);
  const optMagic = optSize >= 2 ? buf.readUInt16LE(lfanew + 24) : 0;
  if (optMagic !== 0x10b && optMagic !== 0x20b && optSize > 0) {
    return { ok: false, kind: 'pe', why: `bad-optmagic:0x${optMagic.toString(16)}` };
  }
  return {
    ok: true,
    kind: 'pe',
    why: 'ok',
    sections: numSections,
    pe32Plus: optMagic === 0x20b,
  };
}

export function checkPng(buf) {
  if (
    buf.length < 8 ||
    buf.readUInt32BE(0) !== 0x89504e47 ||
    buf.readUInt32BE(4) !== 0x0d0a1a0a
  ) {
    return { ok: false, kind: 'png', why: 'no-png-sig' };
  }
  let p = 8;
  let chunks = 0;
  let ihdr = false;
  let idat = false;
  let iend = false;
  let exactEnd = -1;

  while (p + 12 <= buf.length) {
    const len = buf.readUInt32BE(p);
    if (len > 0x7fffffff || p + 12 + len > buf.length) {
      return { ok: false, kind: 'png', why: `trunc-chunk@${p}`, chunks };
    }
    const type = buf.toString('latin1', p + 4, p + 8);
    if (!/^[A-Za-z]{4}$/.test(type)) {
      return { ok: false, kind: 'png', why: `bad-chunk-type@${p}`, chunks };
    }
    const storedCrc = buf.readUInt32BE(p + 8 + len);
    const calcCrc = crc32(buf, p + 4, p + 8 + len);
    if (calcCrc !== storedCrc) {
      return { ok: false, kind: 'png', why: `crc-mismatch:${type}@${p}`, chunks };
    }
    chunks++;
    if (type === 'IHDR') ihdr = true;
    else if (type === 'IDAT') idat = true;
    else if (type === 'IEND') {
      iend = true;
      exactEnd = p + 12 + len;
      break;
    }
    p += 12 + len;
  }

  if (!ihdr || !idat || !iend) {
    return { ok: false, kind: 'png', why: iend ? 'missing-ihdr-or-idat' : 'no-iend', chunks };
  }

  // Detect harmless trailing zero-padding from tail-cluster fallback probes
  let trailingZerosOnly = true;
  for (let i = exactEnd; i < buf.length; i++) {
    if (buf[i] !== 0) {
      trailingZerosOnly = false;
      break;
    }
  }

  return {
    ok: true,
    kind: 'png',
    why: 'ok',
    chunks,
    exactEnd: trailingZerosOnly && exactEnd < buf.length ? exactEnd : buf.length,
  };
}

export function checkJpg(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8 || buf[2] !== 0xff) {
    return { ok: false, kind: 'jpg', why: 'no-soi' };
  }
  const searchFloor = Math.max(2, buf.length - 4096);
  for (let i = buf.length - 2; i >= searchFloor; i--) {
    if (buf[i] === 0xff && buf[i + 1] === 0xd9) {
      let trailingZeros = true;
      for (let k = i + 2; k < buf.length; k++) {
        if (buf[k] !== 0) {
          trailingZeros = false;
          break;
        }
      }
      return {
        ok: true,
        kind: 'jpg',
        why: 'ok',
        exactEnd: trailingZeros ? i + 2 : buf.length,
      };
    }
  }
  return { ok: false, kind: 'jpg', why: 'no-eoi' };
}

export function checkGif(buf) {
  if (buf.length < 14) return { ok: false, kind: 'gif', why: 'too-small' };
  const hdr = buf.toString('latin1', 0, 6);
  if (hdr !== 'GIF87a' && hdr !== 'GIF89a') {
    return { ok: false, kind: 'gif', why: 'no-gif-hdr' };
  }
  for (let i = buf.length - 1; i >= Math.max(13, buf.length - 512); i--) {
    if (buf[i] === 0x3b) {
      const restZero = buf.subarray(i + 1).every((b) => b === 0);
      if (restZero) return { ok: true, kind: 'gif', why: 'ok', exactEnd: i + 1 };
    }
  }
  return { ok: false, kind: 'gif', why: 'no-trailer' };
}

export function checkZip(buf) {
  if (buf.length < 22) return { ok: false, kind: 'zip', why: 'too-small' };
  const sig = buf.readUInt32LE(0);
  // Empty zip (0x06054b50) or standard local file header (0x04034b50) or spanned (0x08074b50)
  if (sig !== 0x04034b50 && sig !== 0x06054b50 && sig !== 0x08074b50) {
    return { ok: false, kind: 'zip', why: 'no-pk-head' };
  }
  const minPos = Math.max(0, buf.length - 65558);
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (
      buf[i] === 0x50 &&
      buf[i + 1] === 0x4b &&
      buf[i + 2] === 0x05 &&
      buf[i + 3] === 0x06
    ) {
      const entries = buf.readUInt16LE(i + 10);
      const cdOffset = buf.readUInt32LE(i + 16);
      const commentLen = buf.readUInt16LE(i + 20);
      if (entries === 0) {
        return { ok: true, kind: 'zip', why: 'ok-empty', entries: 0, exactEnd: i + 22 + commentLen };
      }
      // ZIP64 sentinel (cdOffset === 0xFFFFFFFF)
      if (cdOffset === 0xffffffff) {
        return { ok: true, kind: 'zip', why: 'ok-zip64', entries };
      }
      if (
        cdOffset + 4 <= buf.length &&
        buf.readUInt32LE(cdOffset) === 0x02014b50
      ) {
        return {
          ok: true,
          kind: 'zip',
          why: 'ok',
          entries,
          exactEnd: Math.min(buf.length, i + 22 + commentLen),
        };
      }
    }
  }
  return { ok: false, kind: 'zip', why: 'no-eocd-or-cd' };
}

export function checkPdf(buf) {
  if (buf.length < 16 || buf.toString('latin1', 0, 5) !== '%PDF-') {
    return { ok: false, kind: 'pdf', why: 'no-pdf-hdr' };
  }
  const tail = buf.subarray(Math.max(0, buf.length - 2048));
  const eofIdx = tail.lastIndexOf(Buffer.from('%%EOF'));
  return { ok: eofIdx >= 0, kind: 'pdf', why: eofIdx >= 0 ? 'ok' : 'no-eof' };
}

export function checkSqlite(buf) {
  if (buf.length < 100) return { ok: false, kind: 'sqlite', why: 'too-small' };
  if (buf.toString('latin1', 0, 16) !== 'SQLite format 3\0') {
    return { ok: false, kind: 'sqlite', why: 'no-sqlite-hdr' };
  }
  const rawPage = buf.readUInt16BE(16);
  const pageSize = rawPage === 1 ? 65536 : rawPage;
  const pow2 = pageSize >= 512 && pageSize <= 65536 && (pageSize & (pageSize - 1)) === 0;
  return { ok: pow2, kind: 'sqlite', why: pow2 ? 'ok' : 'bad-pagesize', pageSize };
}

export function checkWebp(buf) {
  if (
    buf.length < 16 ||
    buf.toString('latin1', 0, 4) !== 'RIFF' ||
    buf.toString('latin1', 8, 12) !== 'WEBP'
  ) {
    return { ok: false, kind: 'webp', why: 'no-riff-webp' };
  }
  const riffTotal = buf.readUInt32LE(4) + 8;
  const ok = riffTotal <= buf.length + 8 && riffTotal >= 16;
  return { ok, kind: 'webp', why: ok ? 'ok' : 'webp-size-mismatch' };
}

export function checkWav(buf) {
  if (
    buf.length < 44 ||
    buf.toString('latin1', 0, 4) !== 'RIFF' ||
    buf.toString('latin1', 8, 12) !== 'WAVE'
  ) {
    return { ok: false, kind: 'wav', why: 'no-riff-wave' };
  }
  const riffTotal = buf.readUInt32LE(4) + 8;
  const ok = riffTotal <= buf.length + 8 && riffTotal >= 44;
  return { ok, kind: 'wav', why: ok ? 'ok' : 'riff-size-mismatch', exactEnd: Math.min(buf.length, riffTotal) };
}

export function checkMp4(buf) {
  if (buf.length < 16) return { ok: false, kind: 'mp4', why: 'too-small' };
  const firstType = buf.toString('latin1', 4, 8);
  if (firstType !== 'ftyp' && firstType !== 'moov' && firstType !== 'wide') {
    return { ok: false, kind: 'mp4', why: 'no-ftyp' };
  }
  let p = 0;
  let boxes = 0;
  while (p + 8 <= buf.length && boxes < 4096) {
    let sz = buf.readUInt32BE(p);
    if (sz === 0) {
      boxes++;
      p = buf.length;
      break;
    }
    if (sz === 1) {
      if (p + 16 > buf.length) break;
      sz = Number(buf.readBigUInt64BE(p + 8));
    }
    if (sz < 8 || p + sz > buf.length + 16) break;
    boxes++;
    p += sz;
  }
  const ok = boxes >= 2 && Math.abs(buf.length - p) <= 16;
  return { ok, kind: 'mp4', why: ok ? 'ok' : `box-trunc@${p}/${buf.length}`, boxes };
}

export function checkIcoOrCur(buf, expectedType = null) {
  if (buf.length < 6 || buf.readUInt16LE(0) !== 0) {
    return { ok: false, kind: 'ico', why: 'bad-reserved' };
  }
  const imgType = buf.readUInt16LE(2);
  if ((imgType !== 1 && imgType !== 2) || (expectedType && imgType !== expectedType)) {
    return { ok: false, kind: 'ico', why: `bad-type:${imgType}` };
  }
  const count = buf.readUInt16LE(4);
  if (count <= 0 || count > 256 || 6 + count * 16 > buf.length) {
    return { ok: false, kind: 'ico', why: 'bad-dir-count' };
  }
  for (let i = 0; i < count; i++) {
    const e = 6 + i * 16;
    const sz = buf.readUInt32LE(e + 8);
    const off = buf.readUInt32LE(e + 12);
    if (sz === 0 || off < 6 + count * 16 || off + sz > buf.length) {
      return { ok: false, kind: 'ico', why: `entry-oob:${i}` };
    }
  }
  return { ok: true, kind: imgType === 1 ? 'ico' : 'cur', why: 'ok', entries: count };
}

export function check7z(buf) {
  const ok =
    buf.length >= 32 &&
    buf[0] === 0x37 &&
    buf[1] === 0x7a &&
    buf[2] === 0xbc &&
    buf[3] === 0xaf &&
    buf[4] === 0x27 &&
    buf[5] === 0x1c;
  return { ok, kind: '7z', why: ok ? 'ok' : 'no-7z-sig' };
}

export function checkRar(buf) {
  const ok =
    buf.length >= 14 &&
    buf[0] === 0x52 &&
    buf[1] === 0x61 &&
    buf[2] === 0x72 &&
    buf[3] === 0x21 &&
    buf[4] === 0x1a &&
    buf[5] === 0x07;
  return { ok, kind: 'rar', why: ok ? 'ok' : 'no-rar-sig' };
}

export function checkOle2(buf) {
  const ok =
    buf.length >= 512 &&
    buf.readUInt32BE(0) === 0xd0cf11e0 &&
    buf.readUInt32BE(4) === 0xa1b11ae1;
  return { ok, kind: 'ole2', why: ok ? 'ok' : 'no-ole2-sig' };
}

export function checkTtf(buf) {
  if (buf.length < 12) return { ok: false, kind: 'font', why: 'too-small' };
  const hex = buf.subarray(0, 4).toString('hex');
  const validTag =
    hex === '00010000' || hex === '4f54544f' || hex === '74727565' || hex === '74746366';
  const numTables = hex === '74746366' ? buf.readUInt32BE(8) : buf.readUInt16BE(4);
  const ok = validTag && numTables > 0 && numTables < 1024;
  return { ok, kind: 'font', why: ok ? 'ok' : 'bad-font-hdr' };
}

const TEXT_EXTENSIONS = new Set([
  'txt', 'md', 'json', 'ipynb', 'jsonl', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf',
  'xml', 'html', 'htm', 'svg', 'xsd', 'resx', 'config', 'man', 'admx', 'adml', 'ps1xml',
  'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'css', 'scss', 'py', 'rb', 'go', 'rs', 'c',
  'h', 'cpp', 'hpp', 'cs', 'java', 'kt', 'sh', 'bat', 'cmd', 'ps1', 'psm1', 'psd1',
  'sql', 'csv', 'tsv', 'log', 'reg', 'inf', 'url', 'gitignore', 'env',
]);

let UTF8_FATAL;
try {
  UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });
} catch {
  UTF8_FATAL = null;
}

export function checkTextOrJson(buf, ext) {
  if (buf.length === 0) return { ok: false, kind: 'text', why: 'empty' };
  const sample = buf.subarray(0, Math.min(buf.length, 262144));

  // UTF-16LE BOM (common in Windows .reg / .inf / .xml / PowerShell outputs)
  const isUtf16Le = sample.length >= 2 && sample[0] === 0xff && sample[1] === 0xfe;
  const isUtf16Be = sample.length >= 2 && sample[0] === 0xfe && sample[1] === 0xff;

  if (!isUtf16Le && !isUtf16Be) {
    // Reject obvious binary NUL-heavy chunks
    let nulCount = 0;
    for (let i = 0; i < sample.length; i++) if (sample[i] === 0) nulCount++;
    if (nulCount / sample.length > 0.02) {
      return { ok: false, kind: 'text', why: 'binary-nul-bytes' };
    }
  }

  let utf8Ok = false;
  if (!isUtf16Le && !isUtf16Be && UTF8_FATAL) {
    try {
      // Trim up to 3 trailing bytes in case 256KB slice cut a multi-byte UTF-8 sequence
      const sliceEnd = sample.length < buf.length ? sample.length - 4 : sample.length;
      if (sliceEnd > 0) UTF8_FATAL.decode(sample.subarray(0, sliceEnd));
      utf8Ok = true;
    } catch {
      utf8Ok = false;
    }
  }

  if ((ext === 'json' || ext === 'ipynb') && buf.length <= 16 * 1024 * 1024) {
    const str = buf.toString('utf8').replace(/^\uFEFF/, '');
    try {
      JSON.parse(str);
      return { ok: true, kind: ext, why: 'ok-json-parsed' };
    } catch (err) {
      // Support JSONC (// and /* */ comments, common in VS Code / tsconfig / Windows configs)
      if (ext === 'json') {
        try {
          const stripped = str
            .replace(/\/\*[\s\S]*?\*\//g, '')
            .replace(/^\s*\/\/.*$/gm, '')
            .replace(/,\s*([\]}])/g, '$1');
          JSON.parse(stripped);
          return { ok: true, kind: 'jsonc', why: 'ok-jsonc-parsed' };
        } catch {}
      }
      return { ok: false, kind: ext, why: `json-parse-fail:${err.message.slice(0, 40)}` };
    }
  }

  if (isUtf16Le || isUtf16Be || utf8Ok) {
    return { ok: true, kind: 'text', why: isUtf16Le ? 'ok-utf16le' : 'ok-utf8' };
  }

  // Fallback ASCII printable check (e.g. GBK / Latin-1)
  let asciiPrint = 0;
  let highBytes = 0;
  for (let i = 0; i < sample.length; i++) {
    const b = sample[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) asciiPrint++;
    else if (b >= 0x80) highBytes++;
  }
  const ok = (asciiPrint + highBytes) / sample.length > 0.96;
  return { ok, kind: 'text', why: ok ? 'ok-legacy-encoding' : 'low-printable-ratio' };
}

/**
 * Detect buffer format purely from magic header signature (independent of filename extension).
 */
export function detectSignature(buf) {
  if (!buf || buf.length < 4) return null;
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0x89504e47 && buf.readUInt32BE(4) === 0x0d0a1a0a) return 'png';
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
  if (buf.toString('latin1', 0, 4) === 'GIF8') return 'gif';
  if (buf.toString('latin1', 0, 5) === '%PDF-') return 'pdf';
  if (buf.length >= 16 && buf.toString('latin1', 0, 16) === 'SQLite format 3\0') return 'sqlite';
  const u32 = buf.readUInt32LE(0);
  if (u32 === 0x04034b50 || u32 === 0x06054b50) return 'zip';
  if (buf[0] === 0x4d && buf[1] === 0x5a) return 'pe';
  if (buf.length >= 12 && buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WAVE') return 'wav';
  if (buf.length >= 8 && buf.toString('latin1', 4, 8) === 'ftyp') return 'mp4';
  if (buf.length >= 6 && buf[0] === 0x37 && buf[1] === 0x7a && buf[2] === 0xbc && buf[3] === 0xaf) return '7z';
  if (buf.length >= 6 && buf.toString('latin1', 0, 4) === 'Rar!') return 'rar';
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0xd0cf11e0) return 'ole2';
  if (u32 === 0x504d444d) return 'mdmp';
  if (buf.toString('latin1', 0, 4) === 'regf') return 'regf';
  return null;
}

/**
 * Validate `buf` according to filename extension (or fallback magic detection).
 * Returns `{ ok: boolean | null, kind: string | null, why: string, exactEnd?: number }`.
 * `ok === null` means the extension has no structural rule (untyped binary), distinct from `false`.
 */
export function validateFileBuffer(buf, fileName = '') {
  if (!buf || buf.length === 0) {
    return { ok: false, kind: 'empty', why: 'zero-bytes' };
  }

  // Check if entire buffer (or first 4KB & last 4KB) is all zeros => overwritten / TRIMmed!
  let allZero = true;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== 0) {
      allZero = false;
      break;
    }
  }
  if (allZero) {
    return { ok: false, kind: 'zero', why: 'all-zero-clusters' };
  }

  const dotIdx = fileName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? fileName.slice(dotIdx + 1).toLowerCase() : '';

  switch (ext) {
    case 'exe':
    case 'dll':
    case 'sys':
    case 'ocx':
    case 'cpl':
    case 'drv':
    case 'efi':
    case 'scr':
      return checkPe(buf);
    case 'mui': {
      const pe = checkPe(buf);
      if (pe.ok) return pe;
      if (checkOle2(buf).ok) return { ok: true, kind: 'mui-ole', why: 'ok' };
      return pe.why === 'no-mz' ? { ok: true, kind: 'mui-res', why: 'ok-resource-only' } : pe;
    }
    case 'png':
      return checkPng(buf);
    case 'jpg':
    case 'jpeg':
      return checkJpg(buf);
    case 'gif':
      return checkGif(buf);
    case 'zip':
    case 'docx':
    case 'xlsx':
    case 'pptx':
    case 'jar':
    case 'apk':
    case 'epub':
    case 'nupkg':
    case 'whl':
      return checkZip(buf);
    case 'pdf':
      return checkPdf(buf);
    case 'db':
    case 'sqlite':
    case 'sqlite3':
    case 'anki2':
    case 'anki21': {
      const sq = checkSqlite(buf);
      return sq.ok ? sq : { ok: null, kind: 'db-other', why: 'non-sqlite-db' };
    }
    case 'wav':
      return checkWav(buf);
    case 'webp':
      return checkWebp(buf);
    case 'mp4':
    case 'm4v':
    case 'm4a':
    case 'mov':
    case '3gp':
      return checkMp4(buf);
    case 'ico':
      return checkIcoOrCur(buf, 1);
    case 'cur':
      return checkIcoOrCur(buf, 2);
    case 'bmp':
      return {
        ok: buf.length >= 26 && buf[0] === 0x42 && buf[1] === 0x4d,
        kind: 'bmp',
        why: buf[0] === 0x42 && buf[1] === 0x4d ? 'ok' : 'no-bm',
      };
    case 'ttf':
    case 'otf':
    case 'ttc':
      return checkTtf(buf);
    case '7z':
      return check7z(buf);
    case 'rar':
      return checkRar(buf);
    case 'doc':
    case 'xls':
    case 'ppt':
    case 'msi':
      return checkOle2(buf);
    case 'dmp':
    case 'hdmp':
      return {
        ok: buf.length >= 32 && buf.readUInt32LE(0) === 0x504d444d,
        kind: 'mdmp',
        why: buf.readUInt32LE(0) === 0x504d444d ? 'ok' : 'no-mdmp',
      };
    default: {
      if (TEXT_EXTENSIONS.has(ext)) {
        return checkTextOrJson(buf, ext);
      }
      // Extensionless files (e.g. Chrome 'Bookmarks', 'Cookies', 'Login Data', 'History', '.gitconfig')
      const sig = detectSignature(buf);
      if (sig === 'sqlite') return checkSqlite(buf);
      if (sig === 'png') return checkPng(buf);
      if (sig === 'jpg') return checkJpg(buf);
      if (sig === 'zip') return checkZip(buf);
      if (sig === 'pe') return checkPe(buf);
      if (sig === 'mp4') return checkMp4(buf);
      if (!ext) {
        const txt = checkTextOrJson(buf, 'txt');
        if (txt.ok) return txt;
      }
      return { ok: null, kind: sig, why: 'no-ext-rule' };
    }
  }
}

/**
 * Grade a candidate MFT node's provenance & confidence (Spec §8 Step 6/9 & §10.3 Anti-False-Recovery):
 *
 *   - Grade `A` (PRE_FORMAT_VERIFIED): `inUse=true`, `ctime < formatCutoffMs`
 *   - Grade `B` (TIME_UNKNOWN): `ctime` missing/zero, requires structural validation pass to trust
 *   - Grade `C` (POST_FORMAT_CURRENT_OS): `ctime >= formatCutoffMs` — belongs to current OS / reused slot!
 *   - Grade `D` (DELETED_RECORD): `inUse=false` — deleted file recovery candidate (checked via $Bitmap)
 */
export function classifyProvenance(node, formatCutoffMs = null) {
  if (!node.inUse) {
    return 'D';
  }
  if (formatCutoffMs === null || !Number.isFinite(formatCutoffMs)) {
    return 'A';
  }

  // Prefer $STANDARD_INFORMATION.ctimeMs; cross-check $FILE_NAME.fnCtimeMs if $SI missing
  const siCtime = node.std?.ctimeMs ?? null;
  const fnCtime = node.primaryName?.fnCtimeMs ?? null;
  const effectiveCtime = siCtime !== null ? siCtime : fnCtime;

  if (effectiveCtime === null) {
    return 'B';
  }
  return effectiveCtime < formatCutoffMs ? 'A' : 'C';
}
