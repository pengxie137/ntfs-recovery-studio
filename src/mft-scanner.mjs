// D:\recovery\engine\src\mft-scanner.mjs
// Fragment-aware MftMapper, Volume $Bitmap loader, 4MB chunked sequential MFT scanner,
// and two-pass Extension Record ($ATTRIBUTE_LIST / BaseRecord != 0) multi-extent merger.
import {
  parseMftRecord,
  pickBestName,
  VolumeBitmap,
  filetimeToIso,
} from './ntfs-structures.mjs';

export const CHUNK_READ_BYTES = 4 * 1024 * 1024; // 4 MB aligned sequential chunk

/**
 * Maps virtual MFT record index (0 .. totalRecords - 1) to exact physical disk byte offset
 * across arbitrarily fragmented $MFT runlists via O(log K) binary search.
 * Eliminates the linear `mftOffset + recNo * recordSize` out-of-bounds bug completely.
 */
export class MftMapper {
  constructor(mftRuns, clusterSize, recordSize) {
    this.runs = mftRuns;
    this.clusterSize = clusterSize;
    this.recordSize = recordSize;
    this.segments = [];

    let curRec = 0;
    for (const r of mftRuns) {
      if (r.sparse || r.lcn === null) continue;
      const runBytes = r.count * clusterSize;
      const recCount = Math.floor(runBytes / recordSize);
      if (recCount <= 0) continue;
      this.segments.push({
        startRec: curRec,
        endRec: curRec + recCount,
        diskBase: r.lcn * clusterSize,
        lcn: r.lcn,
        clusterCount: r.count,
      });
      curRec += recCount;
    }
    this.totalRecords = curRec;
  }

  /**
   * Resolve physical byte offset on volume for `recNo`, or `null` if out of range.
   */
  offsetOf(recNo) {
    if (!Number.isInteger(recNo) || recNo < 0 || recNo >= this.totalRecords) return null;
    let lo = 0;
    let hi = this.segments.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const seg = this.segments[mid];
      if (recNo < seg.startRec) hi = mid - 1;
      else if (recNo >= seg.endRec) lo = mid + 1;
      else return seg.diskBase + (recNo - seg.startRec) * this.recordSize;
    }
    return null;
  }

  /**
   * Read and parse a single arbitrary MFT record by `recNo` using exact fragment mapping.
   */
  readRecord(reader, recNo, options = {}) {
    const off = this.offsetOf(recNo);
    if (off === null) return null;
    const raw = reader.readAlignedCopy(off, this.recordSize);
    return parseMftRecord(raw, recNo, {
      recordSize: this.recordSize,
      sectorSize: reader.sectorSize,
      maxClusters: reader.vbr?.totalClusters ?? Infinity,
      inPlace: true,
      ...options,
    });
  }
}

/**
 * Bootstrap MftMapper by reading Record 0 ($MFT) — or Record 0 from $MFTMirr if primary header damaged.
 */
export function buildMftMapper(reader) {
  const vbr = reader.vbr || reader.initNtfs();
  const baseOff = vbr.usingMirror ? vbr.mftMirrOffset : vbr.mftOffset;
  const rec0Raw = reader.readAlignedCopy(baseOff, vbr.recordSize);
  const rec0 = parseMftRecord(rec0Raw, 0, {
    recordSize: vbr.recordSize,
    sectorSize: vbr.bytesPerSector,
    maxClusters: vbr.totalClusters,
    inPlace: true,
  });

  if (!rec0 || rec0.dataExtents.length === 0 || rec0.dataExtents[0].resident) {
    throw new Error('Failed to parse non-resident $DATA runlist from $MFT Record 0');
  }

  // Note: If $MFT itself has an extension record for $DATA, merge its secondary extents too!
  const primary = rec0.dataExtents[0];
  return new MftMapper(primary.runs, vbr.clusterSize, vbr.recordSize);
}

/**
 * Load `$Bitmap` (MFT Record 6) into a `VolumeBitmap` instance for O(1) cluster allocation checks.
 */
export function loadVolumeBitmap(reader, mapper) {
  const vbr = reader.vbr;
  const rec6 = mapper.readRecord(reader, 6, { keepResidentData: true });
  if (!rec6 || rec6.dataExtents.length === 0) return null;

  const ext = rec6.dataExtents[0];
  if (ext.resident && ext.inline) {
    return new VolumeBitmap(ext.inline, vbr.totalClusters);
  }

  const neededBytes = Math.min(
    ext.size > 0 ? ext.size : Math.ceil(vbr.totalClusters / 8),
    Math.ceil(vbr.totalClusters / 8)
  );
  const out = Buffer.alloc(neededBytes);
  let written = 0;

  for (const r of ext.runs) {
    if (written >= neededBytes) break;
    const runBytes = r.count * vbr.clusterSize;
    const take = Math.min(runBytes, neededBytes - written);
    if (r.sparse || r.lcn === null) {
      written += take;
      continue;
    }
    const alignedTake = Math.ceil(take / vbr.bytesPerSector) * vbr.bytesPerSector;
    const chunk = reader.readAlignedCopy(r.lcn * vbr.clusterSize, alignedTake);
    chunk.copy(out, written, 0, Math.min(take, chunk.length));
    written += take;
  }

  return new VolumeBitmap(out, vbr.totalClusters);
}

/**
 * Consolidate one or more `$DATA` extents (sorted by `startingVcn`) into a single unified data descriptor.
 */
function consolidateDataExtents(extents, clusterSize) {
  if (!extents || extents.length === 0) return null;
  if (extents.length === 1 && extents[0].resident) {
    const e = extents[0];
    return {
      resident: true,
      size: e.size,
      allocSize: e.size,
      initSize: e.size,
      compressed: false,
      encrypted: false,
      sparseAttr: false,
      compressionUnit: 0,
      runs: [],
      inline: e.inline,
      extentsMerged: 1,
      runCorrupt: false,
    };
  }

  const nonRes = extents
    .filter((e) => !e.resident)
    .sort((a, b) => a.startingVcn - b.startingVcn);

  if (nonRes.length === 0) return null;

  // Primary metadata (RealSize, AllocSize, InitSize, compression flags) lives on StartingVCN === 0 extent
  const head = nonRes[0];
  const mergedRuns = [];
  let runCorrupt = false;
  let expectedVcn = 0;

  for (const e of nonRes) {
    if (e.runCorrupt) runCorrupt = true;
    // Fill unmapped VCN holes between extents with virtual sparse clusters so offsets never shift
    if (e.startingVcn > expectedVcn) {
      mergedRuns.push({
        lcn: null,
        count: e.startingVcn - expectedVcn,
        sparse: true,
      });
      expectedVcn = e.startingVcn;
    }
    for (const r of e.runs) {
      mergedRuns.push(r);
      expectedVcn += r.count;
    }
  }

  const totalRunBytes =
    mergedRuns.reduce((acc, r) => acc + r.count, 0) * clusterSize;

  return {
    resident: false,
    size: head.startingVcn === 0 ? head.size : totalRunBytes,
    allocSize: head.startingVcn === 0 && head.allocSize > 0 ? head.allocSize : totalRunBytes,
    initSize:
      head.startingVcn === 0 && head.initSize >= 0 && head.initSize <= head.size
        ? head.initSize
        : head.size,
    compressed: head.compressed,
    encrypted: head.encrypted,
    sparseAttr: head.sparseAttr,
    compressionUnit: head.compressionUnit,
    runs: mergedRuns,
    inline: null,
    extentsMerged: nonRes.length,
    missingHeadExtent: head.startingVcn !== 0,
    runCorrupt,
  };
}

/**
 * High-speed full `$MFT` scanner + Two-Pass Extension Record Merger.
 *
 * Pass 1: Sequential 4 MB aligned chunk scan across all `$MFT` segments (~1.0s for 700k records).
 *         Applies `FILE` USA Fixup to every record before attribute parsing.
 *         Separates Base Records (`baseRec === 0`) and Extension Records (`baseRec !== 0`).
 * Pass 2: Validates sequence numbers (`ext.baseSeq === base.seq` or deleted off-by-1) and merges
 *         multi-extent `$DATA` runlists, extra `$FILE_NAME` namespaces, `$STANDARD_INFORMATION`,
 *         and `$INDEX_*` attributes into their owning Base Record.
 */
export function scanFullMft(reader, options = {}) {
  const {
    mapper = buildMftMapper(reader),
    keepResidentData = true,
    keepIndexMeta = false,
    includeSystemRecords = false,
    onProgress = null,
  } = options;

  const vbr = reader.vbr;
  const rs = vbr.recordSize;
  const cs = vbr.clusterSize;
  const chunkMax = Math.floor(CHUNK_READ_BYTES / rs) * rs;
  const chunkBuf = Buffer.allocUnsafe(chunkMax);

  const t0 = Date.now();
  const baseNodes = new Map();
  const extensionRecords = [];

  const stats = {
    totalSlots: mapper.totalRecords,
    mftSegments: mapper.segments.length,
    scannedSlots: 0,
    validFileRecords: 0,
    fixupOkRecords: 0,
    fixupTornRecords: 0,
    baseRecords: 0,
    extensionRecords: 0,
    extensionsMerged: 0,
    extensionsOrphaned: 0,
    multiExtentFiles: 0,
    activeFiles: 0,
    activeDirs: 0,
    deletedFiles: 0,
    deletedDirs: 0,
    residentFiles: 0,
    nonResidentFiles: 0,
    compressedFiles: 0,
    sparseFiles: 0,
    sizeExceedsAllocAfterFixup: 0,
    elapsedMs: 0,
  };

  for (const seg of mapper.segments) {
    let recCursor = seg.startRec;
    let diskCursor = seg.diskBase;
    let bytesRemaining = (seg.endRec - seg.startRec) * rs;

    while (bytesRemaining > 0) {
      const readLen = Math.min(chunkMax, bytesRemaining);
      let got = 0;
      try {
        got = reader.readAlignedInto(chunkBuf, 0, readLen, diskCursor);
      } catch {
        // Fallback record-by-record on bad physical sector within chunk
        got = 0;
      }

      if (got < rs) {
        // Fine-grained fallback across this chunk
        const countInChunk = Math.floor(readLen / rs);
        for (let i = 0; i < countInChunk; i++) {
          const recIdx = recCursor + i;
          stats.scannedSlots++;
          try {
            const single = reader.readAlignedCopy(diskCursor + i * rs, rs);
            processParsed(
              parseMftRecord(single, recIdx, {
                recordSize: rs,
                sectorSize: vbr.bytesPerSector,
                maxClusters: vbr.totalClusters,
                inPlace: true,
                keepResidentData,
              })
            );
          } catch {
            // Unreadable bad sector
          }
        }
      } else {
        const recsRead = Math.floor(got / rs);
        for (let i = 0; i < recsRead; i++) {
          const recIdx = recCursor + i;
          stats.scannedSlots++;
          const slice = chunkBuf.subarray(i * rs, (i + 1) * rs);
          // Mutate slice in-place inside chunkBuf (zero extra allocation per record!)
          const parsed = parseMftRecord(slice, recIdx, {
            recordSize: rs,
            sectorSize: vbr.bytesPerSector,
            maxClusters: vbr.totalClusters,
            inPlace: true,
            keepResidentData,
          });
          processParsed(parsed);
        }
      }

      const stepRecs = Math.floor(readLen / rs);
      recCursor += stepRecs;
      diskCursor += readLen;
      bytesRemaining -= readLen;

      if (onProgress) {
        onProgress({ scanned: stats.scannedSlots, total: mapper.totalRecords });
      }
    }
  }

  function processParsed(rec) {
    if (!rec) return;
    stats.validFileRecords++;
    if (rec.fixupOk) stats.fixupOkRecords++;
    else stats.fixupTornRecords++;

    if (rec.baseRec !== 0) {
      stats.extensionRecords++;
      extensionRecords.push(rec);
      return;
    }

    stats.baseRecords++;
    if (!includeSystemRecords && rec.rec < 16 && rec.rec !== 5) {
      return;
    }

    if (!keepIndexMeta) {
      rec.indexRoot = null;
      rec.indexAllocRuns = null;
    }

    baseNodes.set(rec.rec, rec);
  }

  // Pass 2: Merge Extension Records into Base Records with Sequence Verification
  for (const ext of extensionRecords) {
    const base = baseNodes.get(ext.baseRec);
    if (!base) {
      stats.extensionsOrphaned++;
      continue;
    }

    // Sequence check: live match (ext.baseSeq === base.seq) or deleted pair (base.seq - 1 === ext.baseSeq)
    const seqMatch =
      ext.baseSeq === base.seq || (!base.inUse && base.seq - 1 === ext.baseSeq);
    if (!seqMatch) {
      stats.extensionsOrphaned++;
      continue;
    }

    stats.extensionsMerged++;
    if (!base.std && ext.std) base.std = ext.std;
    if (ext.names.length > 0) base.names.push(...ext.names);
    if (ext.dataExtents.length > 0) base.dataExtents.push(...ext.dataExtents);
    if (ext.ads.length > 0) base.ads.push(...ext.ads);
    if (keepIndexMeta) {
      if (!base.indexRoot && ext.indexRoot) base.indexRoot = ext.indexRoot;
      if (!base.indexAllocRuns && ext.indexAllocRuns) base.indexAllocRuns = ext.indexAllocRuns;
    }
  }

  // Finalize consolidated `$DATA` and best display `$FILE_NAME` on every base node
  for (const node of baseNodes.values()) {
    node.primaryName = pickBestName(node.names);
    node.data = consolidateDataExtents(node.dataExtents, cs);
    // Free intermediate array to save heap memory on 700k-record volumes
    node.dataExtents = null;

    if (node.rec === 5) continue; // Root directory sentinel

    if (node.isDir) {
      if (node.inUse) stats.activeDirs++;
      else stats.deletedDirs++;
    } else {
      if (node.inUse) stats.activeFiles++;
      else stats.deletedFiles++;

      if (node.data) {
        if (node.data.extentsMerged > 1) stats.multiExtentFiles++;
        if (node.data.resident) {
          if (node.data.size > 0) stats.residentFiles++;
        } else {
          stats.nonResidentFiles++;
          if (node.data.compressed) stats.compressedFiles++;
          if (node.data.sparseAttr || node.data.runs.some((r) => r.sparse)) {
            stats.sparseFiles++;
          }
          const runCap = node.data.runs.reduce((a, r) => a + r.count, 0) * cs;
          if (!node.data.compressed && !node.data.sparseAttr && node.data.size > runCap) {
            stats.sizeExceedsAllocAfterFixup++;
          }
        }
      }
    }
  }

  stats.recycleBinRestored = enrichRecycleBinRecords(reader, baseNodes, cs);
  stats.elapsedMs = Date.now() - t0;
  return { mapper, nodes: baseNodes, stats };
}

/**
 * Decode Windows `$Recycle.Bin\<SID>\$Ixxxxxx.<ext>` metadata files and attach
 * `{ originalPath, originalName, deletedAtIso, originalSize }` directly onto the matching `$Rxxxxxx.<ext>` payload node!
 */
export function parseRecycleBinIBuffer(buf) {
  if (!buf || buf.length < 28) return null;
  const ver = Number(buf.readBigUInt64LE(0x00));
  const originalSize = Number(buf.readBigUInt64LE(0x08));
  const deletedFt = buf.readBigUInt64LE(0x10);
  const deletedAtIso = filetimeToIso(deletedFt);
  if (!deletedAtIso) return null;

  let originalPath = '';
  if (ver === 2) {
    const charLen = buf.readUInt32LE(0x18);
    if (charLen <= 0 || charLen > 32768 || 0x1c + charLen * 2 > buf.length) return null;
    originalPath = buf
      .toString('utf16le', 0x1c, 0x1c + charLen * 2)
      .replace(/\0+$/, '');
  } else if (ver === 1) {
    if (buf.length < 544) return null;
    const rawStr = buf.toString('utf16le', 0x18, 0x18 + 520);
    const nulIdx = rawStr.indexOf('\0');
    originalPath = nulIdx >= 0 ? rawStr.slice(0, nulIdx) : rawStr;
  } else {
    return null;
  }

  if (!originalPath) return null;
  const slash = Math.max(originalPath.lastIndexOf('\\'), originalPath.lastIndexOf('/'));
  const originalName = slash >= 0 ? originalPath.slice(slash + 1) : originalPath;
  return { version: ver, originalSize, deletedAtIso, originalPath, originalName };
}

export function enrichRecycleBinRecords(reader, nodes, clusterSize) {
  // Group `$I*` and `$R*` records sharing the same parent directory (SID folder inside $Recycle.Bin)
  const iMetaByKey = new Map();
  const rNodesByKey = new Map();

  for (const node of nodes.values()) {
    if (node.isDir || !node.primaryName || !node.data) continue;
    const nm = node.primaryName.name;
    if (nm.length < 4 || nm[0] !== '$') continue;
    const tag = nm[1].toUpperCase();
    if (tag !== 'I' && tag !== 'R') continue;
    const key = `${node.primaryName.parent}:${nm.slice(2).toLowerCase()}`;

    if (tag === 'I' && node.data.size >= 28 && node.data.size <= 65536) {
      let buf = null;
      if (node.data.resident && node.data.inline) {
        buf = node.data.inline;
      } else if (!node.data.resident && node.data.runs.length > 0 && reader) {
        const r0 = node.data.runs[0];
        if (!r0.sparse && r0.lcn !== null) {
          try {
            buf = reader
              .readAlignedCopy(r0.lcn * clusterSize, Math.min(clusterSize, 65536))
              .subarray(0, node.data.size);
          } catch {}
        }
      }
      const meta = buf ? parseRecycleBinIBuffer(buf) : null;
      if (meta) iMetaByKey.set(key, meta);
    } else if (tag === 'R') {
      rNodesByKey.set(key, node);
    }
  }

  let paired = 0;
  for (const [key, meta] of iMetaByKey.entries()) {
    const rNode = rNodesByKey.get(key);
    if (rNode) {
      rNode.recycleMeta = meta;
      paired++;
    }
  }
  return paired;
}
