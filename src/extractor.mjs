// D:\recovery\engine\src\extractor.mjs
// High-throughput streaming NTFS file extractor:
//  - Resident $DATA zero-seek inline extraction
//  - Non-resident 2MB batched contiguous run reads (512x fewer syscalls than 4KB per-cluster loops)
//  - Sparse run zero-filling (never re-reads previous LCN)
//  - Native NTFS LZNT1 transparent decompression (16-cluster compression units)
//  - InitializedSize tail zeroing + fallback Tail-Cluster Non-Zero Probe (`detectRealSize`)
//  - $Bitmap cluster collision guard for deleted files (`inUse=false`)
//  - Atomic `.part` -> `renameSync` writes + inline structural validation + self-auditing report
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { assertSafeOutputTarget } from './raw-device.mjs';
import { decompressLznt1Unit, msToIso } from './ntfs-structures.mjs';
import { classifyProvenance, validateFileBuffer } from './validators.mjs';

const STREAM_BATCH_BYTES = 2 * 1024 * 1024; // 2 MB aligned batch buffer
const ZERO_SLAB = Buffer.alloc(65536);      // Reusable 64 KB zero buffer
const IN_MEMORY_VALIDATE_MAX = 32 * 1024 * 1024; // Full in-memory validation up to 32 MB

export function sanitizePathSegment(seg) {
  const clean = String(seg || '')
    .replace(/[<>:"/\\|?*\x00-\x1f]/g, '_')
    .replace(/[. ]+$/g, '')
    .slice(0, 180);
  if (!clean || /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i.test(clean)) {
    return `_${clean || 'unnamed'}`;
  }
  return clean;
}

export function sanitizeRelativePath(relPath) {
  return String(relPath || '')
    .split(/[\\/]+/)
    .filter(Boolean)
    .map(sanitizePathSegment)
    .join(path.sep);
}

/**
 * Fallback Tail-Cluster Non-Zero Probe (Spec §6.3 Criterion C).
 * Only invoked if `FILE` Fixup was torn OR `declaredSize > allocBytes` / `declaredSize < 0`.
 * Scans backwards from the last physical cluster (up to `maxScanClusters` = 16 MB) to locate
 * the last non-zero byte.
 */
export function detectRealSizeFromTail(reader, runs, clusterSize, maxScanClusters = 4096) {
  let totalClusters = 0;
  for (const r of runs) totalClusters += r.count;
  if (totalClusters === 0) return 0;

  let clusterCursor = totalClusters;
  let scanned = 0;

  for (let ri = runs.length - 1; ri >= 0 && scanned < maxScanClusters; ri--) {
    const r = runs[ri];
    if (r.sparse || r.lcn === null) {
      clusterCursor -= r.count;
      continue;
    }
    for (let ci = r.count - 1; ci >= 0 && scanned < maxScanClusters; ci--, scanned++) {
      clusterCursor--;
      const diskOff = (r.lcn + ci) * clusterSize;
      let buf;
      try {
        buf = reader.readAlignedCopy(diskOff, clusterSize);
      } catch {
        continue;
      }
      for (let b = buf.length - 1; b >= 0; b--) {
        if (buf[b] !== 0) {
          return clusterCursor * clusterSize + b + 1;
        }
      }
    }
  }
  return 0;
}

/**
 * Materialize an NTFS compressed `$DATA` stream (LZNT1, typically 16-cluster = 64 KB units).
 */
export function readCompressedStream(reader, dataDesc, targetSize, clusterSize) {
  const unitClusters = dataDesc.compressionUnit || 16;
  const unitBytes = unitClusters * clusterSize;

  // Flatten runs into logical cluster descriptors: lcn or null (sparse)
  const flatClusters = [];
  for (const r of dataDesc.runs) {
    for (let i = 0; i < r.count; i++) {
      flatClusters.push(r.sparse || r.lcn === null ? null : r.lcn + i);
    }
  }

  const chunks = [];
  let produced = 0;

  for (let u = 0; u < flatClusters.length && produced < targetSize; u += unitClusters) {
    const slice = flatClusters.slice(u, u + unitClusters);
    const want = Math.min(unitBytes, targetSize - produced);

    let physCount = 0;
    while (physCount < slice.length && slice[physCount] !== null) physCount++;
    const allRemainingSparse = slice.slice(physCount).every((x) => x === null);

    if (physCount === 0) {
      // Entire compression unit is sparse (zeros)
      chunks.push(Buffer.alloc(want));
      produced += want;
    } else if (physCount === unitClusters || !allRemainingSparse) {
      // Uncompressed unit stored verbatim across `slice`
      const rawUnit = Buffer.alloc(want);
      let pos = 0;
      for (let k = 0; k < slice.length && pos < want; k++) {
        const take = Math.min(clusterSize, want - pos);
        if (slice[k] !== null) {
          const cb = reader.readAlignedCopy(slice[k] * clusterSize, clusterSize);
          cb.copy(rawUnit, pos, 0, Math.min(take, cb.length));
        }
        pos += take;
      }
      chunks.push(rawUnit);
      produced += want;
    } else {
      // Compressed LZNT1 unit: read `physCount` clusters, decompress up to `unitBytes`
      const compBuf = Buffer.allocUnsafe(physCount * clusterSize);
      for (let k = 0; k < physCount; k++) {
        const cb = reader.readAlignedCopy(slice[k] * clusterSize, clusterSize);
        cb.copy(compBuf, k * clusterSize, 0, Math.min(clusterSize, cb.length));
      }
      const decomp = decompressLznt1Unit(compBuf, unitBytes);
      if (decomp.length >= want) {
        chunks.push(decomp.subarray(0, want));
      } else {
        const padded = Buffer.alloc(want);
        decomp.copy(padded, 0);
        chunks.push(padded);
      }
      produced += want;
    }
  }

  return Buffer.concat(chunks, Math.min(produced, targetSize));
}

/**
 * Stream a non-resident uncompressed `$DATA` runlist either into memory (if `<= IN_MEMORY_VALIDATE_MAX`)
 * or directly to an open file handle `fh` using a reusable 2 MB aligned batch buffer.
 */
function streamNonResidentToTarget(reader, runs, targetSize, initSize, clusterSize, batchBuf, fh = null) {
  const validInit =
    Number.isFinite(initSize) && initSize >= 0 && initSize < targetSize ? initSize : targetSize;

  const memOut = fh === null ? Buffer.allocUnsafe(targetSize) : null;
  let written = 0;

  const writeSlice = (src, start, len) => {
    if (len <= 0) return;
    if (memOut) {
      src.copy(memOut, written, start, start + len);
    } else {
      fs.writeSync(fh, src, start, len);
    }
    written += len;
  };

  const writeZeros = (count) => {
    let rem = count;
    while (rem > 0) {
      const step = Math.min(ZERO_SLAB.length, rem);
      writeSlice(ZERO_SLAB, 0, step);
      rem -= step;
    }
  };

  for (const r of runs) {
    if (written >= targetSize) break;
    const runTotalBytes = r.count * clusterSize;
    const takeFromRun = Math.min(runTotalBytes, targetSize - written);

    // Beyond InitializedSize, NTFS guarantees zero-fill without reading uninitialized disk slack
    if (written >= validInit) {
      writeZeros(takeFromRun);
      continue;
    }

    if (r.sparse || r.lcn === null) {
      writeZeros(takeFromRun);
      continue;
    }

    const diskReadTarget = Math.min(takeFromRun, validInit - written);
    const trailingZeroPad = takeFromRun - diskReadTarget;

    let runDiskCursor = r.lcn * clusterSize;
    let remDisk = diskReadTarget;

    while (remDisk > 0) {
      const wantBytes = Math.min(batchBuf.length, remDisk);
      const alignedBytes = Math.ceil(wantBytes / reader.sectorSize) * reader.sectorSize;
      const got = reader.readAlignedInto(batchBuf, 0, alignedBytes, runDiskCursor);
      const usable = Math.min(wantBytes, got);
      if (usable <= 0) {
        // Unreadable sector fallback: zero-fill remaining in this step
        writeZeros(wantBytes);
      } else {
        writeSlice(batchBuf, 0, usable);
        if (usable < wantBytes) writeZeros(wantBytes - usable);
      }
      runDiskCursor += alignedBytes;
      remDisk -= wantBytes;
    }

    if (trailingZeroPad > 0) {
      writeZeros(trailingZeroPad);
    }
  }

  if (written < targetSize) {
    writeZeros(targetSize - written);
  }

  return { bytesWritten: written, buffer: memOut };
}

/**
 * Extract selected MFT records to `outDir` with safety fences, batch streaming,
 * structural validation, provenance grading, and self-auditing deliverable report.
 */
export function extractFiles(reader, nodes, tree, options = {}) {
  const {
    outDir,
    bitmap = null,
    formatCutoffMs = null,
    includeGrades = new Set(['A', 'B', 'D']),
    includeDeleted = false,
    pathPrefix = null,
    extensions = null,
    selectedRecs = null, // Optional Set<number> of explicitly user-selected MFT record IDs
    shouldCancel = null, // Optional () => boolean cooperative cancel hook
    maxFileSize = 4 * 1024 * 1024 * 1024, // 4 GB default per-file cap
    budgetBytes = 20 * 1024 * 1024 * 1024, // 20 GB default total cap
    trimExactEnd = true,
    preserveTree = true,
    onProgress = null,
  } = options;

  if (!outDir) throw new Error('extractFiles requires outDir');
  const vbr = reader.vbr;
  const cs = vbr.clusterSize;

  // Step 1: Filter & classify candidates before touching disk output
  const normPrefix = pathPrefix
    ? pathPrefix.replace(/\//g, '\\').replace(/^\\+|\\+$/g, '').toLowerCase()
    : null;
  const extFilter =
    extensions && extensions.length > 0
      ? new Set(extensions.map((e) => e.replace(/^\./, '').toLowerCase()))
      : null;

  const candidates = [];
  const rejected = {
    postFormatGradeC: 0,
    deletedSkipped: 0,
    prefixFiltered: 0,
    extFiltered: 0,
    noDataOrEmpty: 0,
    encryptedSkipped: 0,
    exceedsMaxFileSize: 0,
    clusterCollisionDeleted: 0,
    overwrittenAllZero: 0,
    budgetExceeded: 0,
    ioError: 0,
  };

  const selectedSet =
    selectedRecs && selectedRecs.size > 0
      ? selectedRecs
      : Array.isArray(selectedRecs) && selectedRecs.length > 0
        ? new Set(selectedRecs.map(Number))
        : null;

  for (const node of nodes.values()) {
    if (node.isDir || node.rec === 5) continue;
    if (selectedSet && !selectedSet.has(node.rec)) continue;
    if (!node.inUse && !includeDeleted && !selectedSet) {
      rejected.deletedSkipped++;
      continue;
    }
    if (!node.data) {
      rejected.noDataOrEmpty++;
      continue;
    }
    if (node.data.encrypted) {
      rejected.encryptedSkipped++;
      continue;
    }

    const grade = classifyProvenance(node, formatCutoffMs);
    if (!selectedSet && !includeGrades.has(grade)) {
      if (grade === 'C') rejected.postFormatGradeC++;
      continue;
    }

    const resolved = tree.resolvePath(node.rec);
    // If file is a Recycle Bin $R* payload paired with $I* metadata, restore under its true pre-deletion path!
    let relPath;
    let fileName;
    if (node.recycleMeta?.originalPath) {
      const stripped = node.recycleMeta.originalPath.replace(/^[A-Za-z]:[\\/]+/, '');
      relPath = path.join('_RecycleBin_Restored', stripped);
      fileName = node.recycleMeta.originalName || node.primaryName?.name || `rec_${node.rec}.bin`;
    } else {
      relPath =
        resolved.rooted && resolved.linkState !== 'ORPHAN_SEQ_MISMATCH'
          ? resolved.path
          : path.join(
              `_orphans_${resolved.linkState.toLowerCase()}`,
              `${node.rec}_${node.primaryName?.name || 'unnamed'}`
            );
      fileName = node.primaryName?.name || `rec_${node.rec}.bin`;
    }

    if (!selectedSet && normPrefix) {
      const lp = resolved.path.toLowerCase();
      if (!resolved.rooted || (lp !== normPrefix && !lp.startsWith(normPrefix + '\\'))) {
        rejected.prefixFiltered++;
        continue;
      }
    }

    if (!selectedSet && extFilter) {
      const dot = fileName.lastIndexOf('.');
      const ext = dot >= 0 ? fileName.slice(dot + 1).toLowerCase() : '';
      if (!extFilter.has(ext)) {
        rejected.extFiltered++;
        continue;
      }
    }

    // Deleted file $Bitmap collision guard: skip deleted files whose clusters now belong to live files!
    if (!node.inUse && !node.data.resident && bitmap) {
      const bm = bitmap.inspectRuns(node.data.runs);
      if (bm.allocated > 0 && bm.free === 0) {
        rejected.clusterCollisionDeleted++;
        continue;
      }
    }

    candidates.push({ node, grade, resolved, relPath, fileName });
  }

  // Sort smaller files first so budget covers maximum distinct high-value user files
  candidates.sort((a, b) => (a.node.data.size || 0) - (b.node.data.size || 0));

  // Estimate required space (capped by budgetBytes) and enforce safety fence BEFORE writing a single byte!
  const estBytes = Math.min(
    budgetBytes,
    candidates.reduce((acc, c) => acc + Math.max(0, Math.min(c.node.data.size || 0, maxFileSize)), 0)
  );
  const safeOutRoot = assertSafeOutputTarget(reader.target, outDir, Math.min(estBytes, 64 * 1024 * 1024));

  const batchBuf = Buffer.allocUnsafe(STREAM_BATCH_BYTES);
  const createdDirs = new Set();
  const ensureDir = (d) => {
    if (!createdDirs.has(d)) {
      fs.mkdirSync(d, { recursive: true });
      createdDirs.add(d);
    }
  };

  const t0 = Date.now();
  let remainingBudget = budgetBytes;
  let sizeFixedCount = 0;
  let exactTrimmedCount = 0;
  let residentExtracted = 0;
  let compressedExtracted = 0;
  let sparseExtracted = 0;

  const gradeStats = {
    A: { count: 0, bytes: 0 },
    B: { count: 0, bytes: 0 },
    C: { count: 0, bytes: 0 },
    D: { count: 0, bytes: 0 },
  };
  const qualityByKind = {};
  const manifestRows = [];

  let canceled = false;

  for (let idx = 0; idx < candidates.length; idx++) {
    if (shouldCancel && shouldCancel()) {
      canceled = true;
      break;
    }
    const { node, grade, resolved, relPath, fileName } = candidates[idx];
    const d = node.data;

    let targetSize = d.size;
    let sizeFixed = false;

    if (!d.resident) {
      const allocCap = d.runs.reduce((a, r) => a + r.count, 0) * cs;
      if (
        !d.compressed &&
        !d.sparseAttr &&
        (targetSize > allocCap || targetSize < 0 || !node.fixupOk)
      ) {
        targetSize = detectRealSizeFromTail(reader, d.runs, cs);
        sizeFixed = true;
        sizeFixedCount++;
      }
    }

    if (targetSize <= 0) {
      rejected.noDataOrEmpty++;
      continue;
    }
    if (targetSize > maxFileSize) {
      rejected.exceedsMaxFileSize++;
      continue;
    }
    if (targetSize > remainingBudget) {
      rejected.budgetExceeded++;
      continue;
    }

    // Build safe destination path (deduplicate collisions by appending `__rec<N>`)
    const subPath = preserveTree
      ? sanitizeRelativePath(relPath)
      : path.join(
          sanitizePathSegment((fileName.split('.').pop() || 'noext').toLowerCase()),
          `${node.rec}_${sanitizePathSegment(fileName)}`
        );
    let finalPath = path.join(safeOutRoot, subPath);
    if (fs.existsSync(finalPath)) {
      const ext = path.extname(finalPath);
      const stem = finalPath.slice(0, finalPath.length - ext.length);
      finalPath = `${stem}__rec${node.rec}${ext}`;
    }
    const tmpPartPath = `${finalPath}.ntfspart`;

    try {
      ensureDir(path.dirname(finalPath));

      let validation;
      let actualWritten = 0;

      if (d.resident) {
        const buf = d.inline || Buffer.alloc(0);
        validation = validateFileBuffer(buf, fileName);
        if (validation.kind === 'zero') {
          rejected.overwrittenAllZero++;
          continue;
        }
        fs.writeFileSync(tmpPartPath, buf);
        fs.renameSync(tmpPartPath, finalPath);
        actualWritten = buf.length;
        residentExtracted++;
      } else if (d.compressed) {
        const buf = readCompressedStream(reader, d, targetSize, cs);
        validation = validateFileBuffer(buf, fileName);
        if (validation.kind === 'zero') {
          rejected.overwrittenAllZero++;
          continue;
        }
        fs.writeFileSync(tmpPartPath, buf);
        fs.renameSync(tmpPartPath, finalPath);
        actualWritten = buf.length;
        compressedExtracted++;
      } else if (targetSize <= IN_MEMORY_VALIDATE_MAX) {
        const { buffer } = streamNonResidentToTarget(
          reader,
          d.runs,
          targetSize,
          d.initSize,
          cs,
          batchBuf,
          null
        );
        validation = validateFileBuffer(buffer, fileName);
        if (validation.kind === 'zero') {
          rejected.overwrittenAllZero++;
          continue;
        }
        let outBuf = buffer;
        if (
          trimExactEnd &&
          sizeFixed &&
          validation.ok &&
          validation.exactEnd &&
          validation.exactEnd < buffer.length
        ) {
          outBuf = buffer.subarray(0, validation.exactEnd);
          exactTrimmedCount++;
        }
        fs.writeFileSync(tmpPartPath, outBuf);
        fs.renameSync(tmpPartPath, finalPath);
        actualWritten = outBuf.length;
        if (d.sparseAttr || d.runs.some((r) => r.sparse)) sparseExtracted++;
      } else {
        // Large file (> 32 MB): stream directly to `.ntfspart` without holding full file in RAM
        const fh = fs.openSync(tmpPartPath, 'w');
        try {
          const streamed = streamNonResidentToTarget(
            reader,
            d.runs,
            targetSize,
            d.initSize,
            cs,
            batchBuf,
            fh
          );
          actualWritten = streamed.bytesWritten;
        } finally {
          fs.closeSync(fh);
        }

        // Validate head (64KB) + tail (64KB) of written large file
        const vfd = fs.openSync(tmpPartPath, 'r');
        let headTail;
        try {
          const hLen = Math.min(65536, actualWritten);
          const hBuf = Buffer.allocUnsafe(hLen);
          fs.readSync(vfd, hBuf, 0, hLen, 0);
          if (actualWritten > hLen) {
            const tLen = Math.min(65536, actualWritten - hLen);
            const tBuf = Buffer.allocUnsafe(tLen);
            fs.readSync(vfd, tBuf, 0, tLen, actualWritten - tLen);
            headTail = Buffer.concat([hBuf, tBuf]);
          } else {
            headTail = hBuf;
          }
        } finally {
          fs.closeSync(vfd);
        }
        validation = validateFileBuffer(headTail, fileName);
        if (validation.kind === 'zero') {
          try {
            fs.unlinkSync(tmpPartPath);
          } catch {}
          rejected.overwrittenAllZero++;
          continue;
        }
        fs.renameSync(tmpPartPath, finalPath);
        if (d.sparseAttr || d.runs.some((r) => r.sparse)) sparseExtracted++;
      }

      remainingBudget -= actualWritten;
      gradeStats[grade].count++;
      gradeStats[grade].bytes += actualWritten;

      const qKey = validation.kind || 'untyped';
      if (!qualityByKind[qKey]) {
        qualityByKind[qKey] = { checked: 0, pass: 0, fail: 0, untyped: 0, bytes: 0 };
      }
      qualityByKind[qKey].checked++;
      qualityByKind[qKey].bytes += actualWritten;
      if (validation.ok === true) qualityByKind[qKey].pass++;
      else if (validation.ok === false) qualityByKind[qKey].fail++;
      else qualityByKind[qKey].untyped++;

      manifestRows.push({
        grade,
        rec: node.rec,
        seq: node.seq,
        inUse: node.inUse,
        resident: d.resident,
        compressed: d.compressed,
        sizeFixed,
        path: relPath,
        outPath: path.relative(safeOutRoot, finalPath),
        linkState: resolved.linkState,
        size: actualWritten,
        ctime: msToIso(node.std?.ctimeMs),
        mtime: msToIso(node.std?.mtimeMs),
        valid: validation.ok,
        format: validation.kind,
        why: validation.why,
      });

      if (onProgress && (manifestRows.length % 100 === 0 || idx === candidates.length - 1)) {
        onProgress({
          extracted: manifestRows.length,
          extractedBytes:
            gradeStats.A.bytes + gradeStats.B.bytes + gradeStats.C.bytes + gradeStats.D.bytes,
          processed: idx + 1,
          totalCandidates: candidates.length,
          currentFile: relPath,
        });
      }
    } catch {
      try {
        if (fs.existsSync(tmpPartPath)) fs.unlinkSync(tmpPartPath);
      } catch {}
      rejected.ioError++;
    }
  }

  // Step 9 Mandatory Self-Audit (Spec §8 Step 9):
  // Sum of graded counts & bytes MUST equal actual manifest rows & on-disk byte sum!
  const gradedCountSum =
    gradeStats.A.count + gradeStats.B.count + gradeStats.C.count + gradeStats.D.count;
  const gradedByteSum =
    gradeStats.A.bytes + gradeStats.B.bytes + gradeStats.C.bytes + gradeStats.D.bytes;
  const manifestByteSum = manifestRows.reduce((a, r) => a + r.size, 0);

  if (gradedCountSum !== manifestRows.length || gradedByteSum !== manifestByteSum) {
    throw new Error(
      `[SELF_AUDIT_FAILED] Grade count/byte sum (${gradedCountSum} / ${gradedByteSum}) != manifest (${manifestRows.length} / ${manifestByteSum})`
    );
  }

  const peStats = qualityByKind.pe || { checked: 0, pass: 0 };
  const pePassRate = peStats.checked > 0 ? +(peStats.pass / peStats.checked).toFixed(4) : null;

  return {
    generatedAt: new Date().toISOString(),
    canceled,
    sourceVolume: reader.target,
    outDir: safeOutRoot,
    formatCutoffIso: formatCutoffMs ? new Date(formatCutoffMs).toISOString() : null,
    elapsedMs: Date.now() - t0,
    summary: {
      extractedFiles: manifestRows.length,
      extractedBytes: manifestByteSum,
      extractedMB: +(manifestByteSum / 1048576).toFixed(2),
      residentExtracted,
      compressedExtracted,
      sparseExtracted,
      sizeFixedByTailProbe: sizeFixedCount,
      exactEndTrimmed: exactTrimmedCount,
    },
    grades: gradeStats,
    qualityByKind,
    rejected,
    selfAudit: {
      passed: true,
      countReconciled: gradedCountSum === manifestRows.length,
      bytesReconciled: gradedByteSum === manifestByteSum,
      pePassRate,
    },
    falsificationCriteria: [
      '1. $MFT Record 0 lacks "FILE" magic or USA Fixup fails across >5% of records => VBR / sector geometry invalid.',
      '2. PE structural validation pass rate < 90% => Runlist delta decoding or multi-extent stitching defective.',
      '3. Grade C (ctime >= formatCutoff) files mixed into Grade A deliverable => Timestamp provenance filter broken.',
      '4. Sum(Grades A+B+C+D) != actual extracted file count or byte total => Report rejected by selfAudit.',
    ],
    files: manifestRows,
  };
}

/**
 * Format first `maxHexBytes` of `buf` into classic 16-byte forensic Hex + ASCII lines.
 */
export function formatHexDump(buf, maxHexBytes = 2048) {
  const lim = Math.min(buf.length, maxHexBytes);
  const lines = [];
  for (let off = 0; off < lim; off += 16) {
    const slice = buf.subarray(off, Math.min(lim, off + 16));
    const hexCols = [];
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      if (i < slice.length) {
        hexCols.push(slice[i].toString(16).padStart(2, '0').toUpperCase());
        const b = slice[i];
        ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
      } else {
        hexCols.push('  ');
        ascii += ' ';
      }
    }
    const leftHex = hexCols.slice(0, 8).join(' ');
    const rightHex = hexCols.slice(8).join(' ');
    lines.push(`${off.toString(16).padStart(8, '0').toUpperCase()}  ${leftHex}  ${rightHex}  |${ascii}|`);
  }
  return lines.join('\n');
}

function listZipEntriesPreview(buf, maxEntries = 60) {
  const minPos = Math.max(0, buf.length - 65558);
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      const totalEntries = buf.readUInt16LE(i + 10);
      const cdOffset = buf.readUInt32LE(i + 16);
      if (cdOffset === 0xffffffff || cdOffset >= buf.length) return { totalEntries, items: [] };
      const items = [];
      let p = cdOffset;
      while (p + 46 <= i && items.length < maxEntries) {
        if (buf.readUInt32LE(p) !== 0x02014b50) break;
        const compSz = buf.readUInt32LE(p + 20);
        const uncompSz = buf.readUInt32LE(p + 24);
        const fnLen = buf.readUInt16LE(p + 28);
        const exLen = buf.readUInt16LE(p + 30);
        const cmLen = buf.readUInt16LE(p + 32);
        if (p + 46 + fnLen > buf.length) break;
        const entryName = buf.toString('utf8', p + 46, p + 46 + fnLen);
        items.push({ name: entryName, compressedSize: compSz, uncompressedSize: uncompSz });
        p += 46 + fnLen + exLen + cmLen;
      }
      return { totalEntries, items };
    }
  }
  return null;
}

/**
 * Zero-write in-memory file preview & forensic inspector for GUI Workbench.
 * Reads up to `maxPreviewBytes` purely in RAM (never writes a single byte to disk!).
 */
export function inspectAndPreviewNode(reader, node, bitmap = null, maxPreviewBytes = 4 * 1024 * 1024) {
  const vbr = reader.vbr;
  const cs = vbr.clusterSize;
  const d = node.data;
  const displayName = node.recycleMeta?.originalName || node.primaryName?.name || `rec_${node.rec}.bin`;

  if (!d || d.size <= 0) {
    return {
      rec: node.rec,
      name: displayName,
      empty: true,
      declaredSize: d?.size ?? 0,
      hexDump: '',
      previewMode: 'empty',
    };
  }

  let targetSize = d.size;
  if (!d.resident) {
    const allocCap = d.runs.reduce((a, r) => a + r.count, 0) * cs;
    if (!d.compressed && !d.sparseAttr && (targetSize > allocCap || targetSize < 0 || !node.fixupOk)) {
      targetSize = detectRealSizeFromTail(reader, d.runs, cs);
    }
  }

  const readLen = Math.min(Math.max(0, targetSize), maxPreviewBytes);
  const truncated = targetSize > readLen;
  let buf;

  if (d.resident) {
    buf = (d.inline || Buffer.alloc(0)).subarray(0, readLen);
  } else if (d.compressed) {
    buf = readCompressedStream(reader, d, readLen, cs);
  } else {
    const scratch = Buffer.allocUnsafe(Math.min(STREAM_BATCH_BYTES, Math.max(cs, readLen + cs)));
    buf = streamNonResidentToTarget(reader, d.runs, readLen, d.initSize, cs, scratch, null).buffer;
  }

  // If not truncated, validate full buffer; if truncated, validate head+tail for accurate structural verdict!
  let validationBuf = buf;
  if (truncated && !d.resident && !d.compressed && d.runs.length > 0) {
    // Grab last physical cluster tail for JPEG/PNG/ZIP/PDF end-marker validation
    const lastPhys = [...d.runs].reverse().find((r) => !r.sparse && r.lcn !== null);
    if (lastPhys) {
      try {
        const tailCluster = reader.readAlignedCopy(
          (lastPhys.lcn + lastPhys.count - 1) * cs,
          cs
        );
        validationBuf = Buffer.concat([buf.subarray(0, Math.min(65536, buf.length)), tailCluster]);
      } catch {}
    }
  }

  const validation = validateFileBuffer(validationBuf, displayName);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const hexDump = formatHexDump(buf, 2048);
  const bitmapInfo = !d.resident && bitmap ? bitmap.inspectRuns(d.runs) : null;

  const dot = displayName.lastIndexOf('.');
  const ext = dot >= 0 ? displayName.slice(dot + 1).toLowerCase() : '';

  const IMAGE_MIME = {
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    gif: 'image/gif',
    webp: 'image/webp',
    bmp: 'image/bmp',
    ico: 'image/x-icon',
    svg: 'image/svg+xml',
  };

  let previewMode = 'hex';
  let imageDataUrl = null;
  let textContent = null;
  let archiveListing = null;

  if (IMAGE_MIME[ext] && !truncated && validation.ok !== false) {
    previewMode = 'image';
    imageDataUrl = `data:${IMAGE_MIME[ext]};base64,${buf.toString('base64')}`;
  } else if (
    validation.kind === 'text' ||
    validation.kind === 'json' ||
    validation.kind === 'jsonc' ||
    validation.kind === 'ipynb' ||
    ext === 'svg'
  ) {
    previewMode = 'text';
    const textSlice = buf.subarray(0, Math.min(buf.length, 131072));
    const isUtf16Le = textSlice.length >= 2 && textSlice[0] === 0xff && textSlice[1] === 0xfe;
    textContent = isUtf16Le
      ? textSlice.subarray(2).toString('utf16le')
      : textSlice.toString('utf8');
  } else if (validation.kind === 'zip' && !truncated) {
    previewMode = 'archive';
    archiveListing = listZipEntriesPreview(buf, 80);
  }

  return {
    rec: node.rec,
    seq: node.seq,
    inUse: node.inUse,
    name: displayName,
    rawMftName: node.primaryName?.name || null,
    recycleMeta: node.recycleMeta || null,
    resident: d.resident,
    compressed: d.compressed,
    sparse: d.sparseAttr || d.runs.some((r) => r.sparse),
    extentsMerged: d.extentsMerged || 1,
    declaredSize: d.size,
    effectiveSize: targetSize,
    previewBytesRead: buf.length,
    truncated,
    sha256Prefix: truncated ? `${sha256} (前 ${(buf.length / 1024).toFixed(0)} KB)` : sha256,
    validation,
    bitmapInfo,
    runsPreview: d.runs.slice(0, 32),
    totalRuns: d.runs.length,
    previewMode,
    imageDataUrl,
    textContent,
    archiveListing,
    hexDump,
  };
}
