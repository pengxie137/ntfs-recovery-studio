// D:\recovery\engine\src\raw-carver.mjs
// $Bitmap-guided unallocated free-space file signature carver.
// Recovers contiguous PNG, JPEG, PDF, ZIP/Office, and SQLite3 files whose MFT records were overwritten.
import fs from 'node:fs';
import path from 'node:path';
import { assertSafeOutputTarget } from './raw-device.mjs';
import { checkPng, checkJpg, checkPdf, checkZip, checkSqlite } from './validators.mjs';

const CARVE_WINDOW_BYTES = 2 * 1024 * 1024; // 2 MB aligned read window

function tryCarveAtCluster(buf, off, maxGrabBytes) {
  const avail = Math.min(buf.length - off, maxGrabBytes);
  if (avail < 64) return null;

  // 1. PNG: 89 50 4E 47 0D 0A 1A 0A -> walk chunks until IEND
  if (
    buf[off] === 0x89 &&
    buf[off + 1] === 0x50 &&
    buf[off + 2] === 0x4e &&
    buf[off + 3] === 0x47 &&
    buf.readUInt32BE(off + 4) === 0x0d0a1a0a
  ) {
    let p = off + 8;
    while (p + 12 <= off + avail) {
      const len = buf.readUInt32BE(p);
      if (len > avail || p + 12 + len > off + avail) break;
      const type = buf.toString('latin1', p + 4, p + 8);
      p += 12 + len;
      if (type === 'IEND') {
        const candidate = buf.subarray(off, p);
        if (checkPng(candidate).ok) return { ext: 'png', data: candidate };
        break;
      }
    }
    return null;
  }

  // 2. JPEG: FF D8 FF (E0/E1/DB/EE/FE) -> segment walk to FF D9
  if (
    buf[off] === 0xff &&
    buf[off + 1] === 0xd8 &&
    buf[off + 2] === 0xff &&
    [0xe0, 0xe1, 0xe2, 0xdb, 0xee, 0xfe, 0xc0, 0xc4].includes(buf[off + 3])
  ) {
    let p = off + 2;
    let inSos = false;
    while (p + 2 <= off + avail) {
      if (!inSos) {
        if (buf[p] !== 0xff) break;
        while (p < off + avail && buf[p] === 0xff) p++;
        if (p >= off + avail) break;
        const marker = buf[p++];
        if (marker === 0xd9) {
          const candidate = buf.subarray(off, p);
          if (candidate.length >= 256 && checkJpg(candidate).ok) {
            return { ext: 'jpg', data: candidate };
          }
          break;
        }
        if (marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) continue;
        if (p + 2 > off + avail) break;
        const segLen = buf.readUInt16BE(p);
        if (segLen < 2 || p + segLen > off + avail) break;
        p += segLen;
        if (marker === 0xda) inSos = true; // Entropy-coded scan data until non-stuffed FF D9
      } else {
        const ff = buf.indexOf(0xff, p);
        if (ff < 0 || ff + 1 >= off + avail) break;
        const nxt = buf[ff + 1];
        if (nxt === 0x00 || (nxt >= 0xd0 && nxt <= 0xd7)) {
          p = ff + 2;
          continue;
        }
        if (nxt === 0xd9) {
          const candidate = buf.subarray(off, ff + 2);
          if (candidate.length >= 256 && checkJpg(candidate).ok) {
            return { ext: 'jpg', data: candidate };
          }
        }
        break;
      }
    }
    return null;
  }

  // 3. PDF: "%PDF-1." or "%PDF-2." -> locate last "%%EOF"
  if (
    buf[off] === 0x25 &&
    buf[off + 1] === 0x50 &&
    buf[off + 2] === 0x44 &&
    buf[off + 3] === 0x46 &&
    buf[off + 4] === 0x2d
  ) {
    const slice = buf.subarray(off, off + avail);
    const eofIdx = slice.indexOf('%%EOF');
    if (eofIdx > 64) {
      let endPos = eofIdx + 5;
      while (endPos < slice.length && (slice[endPos] === 0x0d || slice[endPos] === 0x0a)) endPos++;
      const candidate = slice.subarray(0, endPos);
      if (checkPdf(candidate).ok) return { ext: 'pdf', data: candidate };
    }
    return null;
  }

  // 4. ZIP / DOCX / XLSX / PPTX: 50 4B 03 04 -> EOCD 50 4B 05 06 whose cdOffset + cdSize matches!
  if (
    buf[off] === 0x50 &&
    buf[off + 1] === 0x4b &&
    buf[off + 2] === 0x03 &&
    buf[off + 3] === 0x04
  ) {
    const slice = buf.subarray(off, off + avail);
    let searchFrom = 30;
    while (searchFrom < slice.length - 22) {
      const eocd = slice.indexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]), searchFrom);
      if (eocd < 0 || eocd + 22 > slice.length) break;
      const cdSize = slice.readUInt32LE(eocd + 12);
      const cdOff = slice.readUInt32LE(eocd + 16);
      const commentLen = slice.readUInt16LE(eocd + 20);
      if (cdOff + cdSize === eocd && eocd + 22 + commentLen <= slice.length) {
        const candidate = slice.subarray(0, eocd + 22 + commentLen);
        if (checkZip(candidate).ok) {
          // Detect Office OpenXML subtype from local filename headers
          const headLatin = candidate.subarray(0, Math.min(candidate.length, 4096)).toString('latin1');
          let ext = 'zip';
          if (headLatin.includes('word/')) ext = 'docx';
          else if (headLatin.includes('xl/')) ext = 'xlsx';
          else if (headLatin.includes('ppt/')) ext = 'pptx';
          return { ext, data: candidate };
        }
      }
      searchFrom = eocd + 4;
    }
    return null;
  }

  // 5. SQLite3: "SQLite format 3\0" -> exact file size = pageSize * pageCount (@ +28 uint32BE)
  if (
    avail >= 100 &&
    buf[off] === 0x53 &&
    buf[off + 1] === 0x51 &&
    buf[off + 2] === 0x4c &&
    buf.toString('latin1', off, off + 16) === 'SQLite format 3\0'
  ) {
    const rawPage = buf.readUInt16BE(off + 16);
    const pageSize = rawPage === 1 ? 65536 : rawPage;
    const pageCount = buf.readUInt32BE(off + 28);
    const totalLen = pageSize * pageCount;
    if (totalLen >= pageSize && totalLen <= avail) {
      const candidate = buf.subarray(off, off + totalLen);
      if (checkSqlite(candidate).ok) return { ext: 'sqlite', data: candidate };
    }
  }

  return null;
}

/**
 * Scan unallocated (`$Bitmap` free) clusters across `[startLcn, startLcn + maxScanMB)`
 * and carve intact signature-verified files to `outDir`.
 */
export function carveUnallocatedSpace(reader, bitmap, options = {}) {
  const {
    outDir,
    startLcn = 0,
    maxScanMB = 512,
    maxFiles = 200,
    maxCarveFileBytes = 8 * 1024 * 1024,
    shouldCancel = null,
    onProgress = null,
  } = options;

  const vbr = reader.vbr;
  const cs = vbr.clusterSize;
  const safeOut = assertSafeOutputTarget(reader.target, outDir, 16 * 1024 * 1024);

  const maxClustersToScan = Math.floor((maxScanMB * 1048576) / cs);
  const windowClusters = Math.floor(CARVE_WINDOW_BYTES / cs);
  const buf = Buffer.allocUnsafe(windowClusters * cs + maxCarveFileBytes);

  let scannedFreeClusters = 0;
  let cursorLcn = Math.max(0, startLcn);
  const endLcn = Math.min(vbr.totalClusters, cursorLcn + maxClustersToScan * 4);
  const carved = [];
  const byExt = {};
  const t0 = Date.now();

  while (
    cursorLcn < endLcn &&
    scannedFreeClusters < maxClustersToScan &&
    carved.length < maxFiles
  ) {
    if (shouldCancel && shouldCancel()) break;

    // Skip allocated runs quickly via $Bitmap
    if (bitmap && bitmap.isAllocated(cursorLcn)) {
      cursorLcn++;
      continue;
    }

    // Measure contiguous free run starting at cursorLcn (up to windowClusters)
    let freeRun = 0;
    while (
      cursorLcn + freeRun < vbr.totalClusters &&
      freeRun < windowClusters &&
      (!bitmap || !bitmap.isAllocated(cursorLcn + freeRun))
    ) {
      freeRun++;
    }
    if (freeRun === 0) break;

    // Read freeRun + lookahead tail so files spanning window edge still carve cleanly
    const readClusters = Math.min(
      vbr.totalClusters - cursorLcn,
      freeRun + Math.ceil(maxCarveFileBytes / cs)
    );
    const readBytes = readClusters * cs;
    let got = 0;
    try {
      got = reader.readAlignedInto(buf, 0, readBytes, cursorLcn * cs);
    } catch {
      cursorLcn += freeRun;
      continue;
    }

    const activeSpanBytes = Math.min(got, freeRun * cs);
    let byteOff = 0;
    while (byteOff + cs <= activeSpanBytes && carved.length < maxFiles) {
      const hit = tryCarveAtCluster(buf, byteOff, got - byteOff);
      if (hit) {
        const hitLcn = cursorLcn + Math.floor(byteOff / cs);
        const subDir = path.join(safeOut, hit.ext);
        fs.mkdirSync(subDir, { recursive: true });
        const fname = `carved_lcn${hitLcn}_${hit.data.length}B.${hit.ext}`;
        const fpath = path.join(subDir, fname);
        const tmp = `${fpath}.ntfspart`;
        fs.writeFileSync(tmp, hit.data);
        fs.renameSync(tmp, fpath);

        byExt[hit.ext] = (byExt[hit.ext] || 0) + 1;
        carved.push({
          lcn: hitLcn,
          ext: hit.ext,
          size: hit.data.length,
          outPath: path.relative(safeOut, fpath),
        });

        // Advance past carved clusters
        const stepClusters = Math.max(1, Math.ceil(hit.data.length / cs));
        byteOff += stepClusters * cs;
      } else {
        byteOff += cs; // NTFS files always begin on a cluster boundary
      }
    }

    scannedFreeClusters += freeRun;
    cursorLcn += freeRun;

    if (onProgress) {
      onProgress({
        scannedMB: +((scannedFreeClusters * cs) / 1048576).toFixed(1),
        targetMB: maxScanMB,
        carvedCount: carved.length,
        cursorLcn,
      });
    }
  }

  return {
    outDir: safeOut,
    elapsedMs: Date.now() - t0,
    scannedFreeMB: +((scannedFreeClusters * cs) / 1048576).toFixed(2),
    lastLcn: cursorLcn,
    carvedCount: carved.length,
    byExt,
    files: carved,
  };
}
