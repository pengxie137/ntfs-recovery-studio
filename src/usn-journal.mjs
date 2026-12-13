// D:\recovery\engine\src\usn-journal.mjs
// Fast reader for NTFS `$Extend\$UsnJrnl:$J` Change Journal tail records.
// Skips multi-gigabyte leading sparse regions in O(1) to extract recent FILE_DELETE and RENAME events.
import {
  ATTR_DATA,
  decodeRunlist,
  filetimeToIso,
  applyUsaFixup,
  FILE_SIGNATURE,
} from './ntfs-structures.mjs';

export const USN_REASON_FILE_CREATE = 0x00000100;
export const USN_REASON_FILE_DELETE = 0x00000200;
export const USN_REASON_RENAME_OLD_NAME = 0x00001000;
export const USN_REASON_RENAME_NEW_NAME = 0x00002000;
export const USN_REASON_DATA_OVERWRITE = 0x00000001;
export const USN_REASON_DATA_TRUNCATION = 0x00000004;

export function formatUsnReasons(mask) {
  const out = [];
  if (mask & USN_REASON_FILE_DELETE) out.push('DELETE');
  if (mask & USN_REASON_RENAME_OLD_NAME) out.push('RENAME_FROM');
  if (mask & USN_REASON_RENAME_NEW_NAME) out.push('RENAME_TO');
  if (mask & USN_REASON_FILE_CREATE) out.push('CREATE');
  if (mask & USN_REASON_DATA_TRUNCATION) out.push('TRUNCATE');
  if (mask & USN_REASON_DATA_OVERWRITE) out.push('OVERWRITE');
  return out;
}

/**
 * Parse USN_RECORD_V2 entries inside a physical buffer chunk of `$UsnJrnl:$J`.
 * USN records are 8-byte aligned and never cross 4096-byte page boundaries (zero-padded at page tail).
 */
export function parseUsnBuffer(buf, filterMask = USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME) {
  const events = [];
  const pageSize = 4096;

  for (let pageBase = 0; pageBase < buf.length; pageBase += pageSize) {
    const pageEnd = Math.min(buf.length, pageBase + pageSize);
    let p = pageBase;

    while (p + 60 <= pageEnd) {
      const recLen = buf.readUInt32LE(p + 0x00);
      if (recLen === 0) {
        // Zero-padding until next 4KB page boundary; scan forward for next 8B-aligned non-zero length
        p += 8;
        while (p + 60 <= pageEnd && buf.readUInt32LE(p) === 0) p += 8;
        if (p + 60 > pageEnd) break;
        continue;
      }

      const majorVer = buf.readUInt16LE(p + 0x04);
      if (recLen < 60 || recLen > pageSize || (recLen & 7) !== 0 || p + recLen > pageEnd || majorVer !== 2) {
        p += 8;
        continue;
      }

      const fileRef = buf.readBigUInt64LE(p + 0x08);
      const parentRef = buf.readBigUInt64LE(p + 0x10);
      const usn = buf.readBigInt64LE(p + 0x18);
      const tsRaw = buf.readBigUInt64LE(p + 0x20);
      const reason = buf.readUInt32LE(p + 0x28);
      const fileAttrs = buf.readUInt32LE(p + 0x34);
      const fnBytes = buf.readUInt16LE(p + 0x38);
      const fnOff = buf.readUInt16LE(p + 0x3a);

      if (fnOff >= 60 && fnBytes > 0 && fnBytes <= 510 && p + fnOff + fnBytes <= p + recLen) {
        const tsIso = filetimeToIso(tsRaw);
        if (tsIso && (filterMask === 0 || (reason & filterMask) !== 0)) {
          const name = buf.toString('utf16le', p + fnOff, p + fnOff + fnBytes);
          if (!/[\x00-\x1f]/.test(name)) {
            events.push({
              usn: usn.toString(),
              timestamp: tsIso,
              rec: Number(fileRef & 0xffffffffffffn),
              seq: Number((fileRef >> 48n) & 0xffffn),
              parentRec: Number(parentRef & 0xffffffffffffn),
              parentSeq: Number((parentRef >> 48n) & 0xffffn),
              reasonMask: reason,
              reasons: formatUsnReasons(reason),
              isDir: (fileAttrs & 0x10) !== 0,
              name,
            });
          }
        }
      }

      p += recLen;
    }
  }

  return events;
}

/**
 * Locate `$Extend\$UsnJrnl` in `nodes`, read its `$J` named non-resident stream's tail physical runs,
 * and return the newest `maxEvents` delete/rename journal records enriched with parent directory paths.
 */
export function scanUsnJournal(reader, mapper, nodes, tree = null, options = {}) {
  const {
    tailBytes = 16 * 1024 * 1024, // Scan newest 16 MB of physical journal tail
    maxEvents = 1000,
    filterMask = USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME,
  } = options;

  // Locate `$Extend\$UsnJrnl` in `nodes` — `$J` named stream extents are already merged in `node.ads`!
  const vbr = reader.vbr;
  let usnNode = null;
  for (const node of nodes.values()) {
    if (node.primaryName?.name === '$UsnJrnl') {
      usnNode = node;
      break;
    }
  }
  if (!usnNode) {
    return { found: false, events: [], scannedBytes: 0 };
  }
  const usnRecNo = usnNode.rec;

  const jExtents = (usnNode.ads || [])
    .filter((a) => a.name === '$J' && !a.resident && Array.isArray(a.runs) && a.runs.length > 0)
    .map((a) => ({ startVcn: a.startingVcn || 0, realSz: a.size, runs: a.runs }));

  // Fallback direct record parse if `nodes` was constructed without `ads`
  if (jExtents.length === 0) {
    const off = mapper.offsetOf(usnRecNo);
    if (off !== null) {
      const raw = reader.readAlignedCopy(off, vbr.recordSize);
      if (raw.readUInt32LE(0) === FILE_SIGNATURE) {
        applyUsaFixup(raw, vbr.recordSize, vbr.bytesPerSector);
        let p = raw.readUInt16LE(0x14);
        while (p + 16 <= vbr.recordSize) {
          const t = raw.readUInt32LE(p);
          if (t === 0xffffffff || t === 0) break;
          const l = raw.readUInt32LE(p + 4);
          if (l < 16 || p + l > vbr.recordSize) break;
          const nr = raw.readUInt8(p + 8);
          const nl = raw.readUInt8(p + 9);
          const no = raw.readUInt16LE(p + 0x0a);
          if (t === ATTR_DATA && nr === 1 && nl === 2 && raw.toString('utf16le', p + no, p + no + 4) === '$J') {
            const startVcn = Number(raw.readBigUInt64LE(p + 0x10));
            const realSz = Number(raw.readBigUInt64LE(p + 0x30));
            const ro = raw.readUInt16LE(p + 0x20);
            const dec = decodeRunlist(raw, p + ro, p + l, vbr.totalClusters);
            jExtents.push({ startVcn, realSz, runs: dec.runs });
          }
          p += l;
        }
      }
    }
  }

  if (jExtents.length === 0) {
    return { found: false, usnRecNo, events: [], scannedBytes: 0 };
  }

  jExtents.sort((a, b) => a.startVcn - b.startVcn);
  const physRuns = [];
  for (const ext of jExtents) {
    for (const r of ext.runs) {
      if (!r.sparse && r.lcn !== null) physRuns.push(r);
    }
  }

  // Read from the tail of `physRuns` up to `tailBytes`
  const cs = vbr.clusterSize;
  const tailSlices = [];
  let remaining = tailBytes;
  for (let i = physRuns.length - 1; i >= 0 && remaining > 0; i--) {
    const r = physRuns[i];
    const runBytes = r.count * cs;
    const take = Math.min(runBytes, remaining);
    const startOff = r.lcn * cs + (runBytes - take);
    const data = reader.readAlignedCopy(startOff, take);
    tailSlices.unshift(data);
    remaining -= data.length;
  }

  const combined = Buffer.concat(tailSlices);
  const allEvents = parseUsnBuffer(combined, filterMask);
  const recent = allEvents.slice(-maxEvents).reverse();

  if (tree) {
    for (const ev of recent) {
      const parentResolved = tree.resolvePath(ev.parentRec);
      ev.parentPath = parentResolved.path || '';
      ev.fullPath = ev.parentPath ? `${ev.parentPath}\\${ev.name}` : ev.name;
      const liveNode = nodes.get(ev.rec);
      ev.mftState = !liveNode
        ? 'MISSING'
        : liveNode.seq === ev.seq
          ? liveNode.inUse
            ? 'LIVE'
            : 'DELETED_INTACT'
          : !liveNode.inUse && liveNode.seq - 1 === ev.seq
            ? 'DELETED_INTACT'
            : 'SLOT_REUSED';
    }
  }

  return {
    found: true,
    usnRecNo,
    physicalRuns: physRuns.length,
    scannedBytes: combined.length,
    totalMatchedEvents: allEvents.length,
    events: recent,
  };
}
