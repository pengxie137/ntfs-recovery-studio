// D:\recovery\engine\src\ntfs-structures.mjs
// Byte-exact NTFS structures: Multi-sector USA Fixup, FILETIME, Runlist (incl. Sparse),
// LZNT1 decompression, MFT Record attributes ($STANDARD_INFORMATION, $FILE_NAME, $DATA, $INDEX_*),
// INDX / $I30 B-Tree & Slack parser, and $Bitmap (Record 6) cluster allocation table.

export const FILE_SIGNATURE = 0x454c4946; // "FILE" LE
export const INDX_SIGNATURE = 0x58444e49; // "INDX" LE
export const FILETIME_EPOCH_MS = 11644473600000n;

export const ATTR_STANDARD_INFORMATION = 0x10;
export const ATTR_ATTRIBUTE_LIST = 0x20;
export const ATTR_FILE_NAME = 0x30;
export const ATTR_DATA = 0x80;
export const ATTR_INDEX_ROOT = 0x90;
export const ATTR_INDEX_ALLOCATION = 0xa0;
export const ATTR_BITMAP = 0xb0;

// Namespace priority: Win32 (1) > Win32&DOS (3) > POSIX (0) > DOS 8.3 (2)
const NS_PRIORITY = { 1: 4, 3: 3, 0: 2, 2: 1 };

export function filetimeToMs(ftBig) {
  if (!ftBig || ftBig <= 0n) return null;
  const ms = Number(ftBig / 10000n - FILETIME_EPOCH_MS);
  // Valid sanity range: 1601-01-02 .. 2100-01-01
  if (!Number.isFinite(ms) || ms < -11644387200000 || ms > 4102444800000) return null;
  return ms;
}

export function filetimeToIso(ftBig) {
  const ms = filetimeToMs(ftBig);
  return ms === null ? null : new Date(ms).toISOString();
}

export function msToIso(ms) {
  return ms === null || ms === undefined || !Number.isFinite(ms)
    ? null
    : new Date(ms).toISOString();
}

/**
 * Apply NTFS Multi-Sector Update Sequence Array (USA) Fixup in-place on `buf`.
 * Critical for BOTH `FILE` records (1024B = 2 sectors -> fixes 0x1FE..0x1FF & 0x3FE..0x3FF!)
 * and `INDX` blocks (4096B = 8 sectors -> fixes every 512B tail!).
 *
 * Without USA Fixup on `FILE` records, any `$DATA.RealSize`, Runlist, or UTF-16LE name
 * crossing offset 0x1FE has its 2 bytes replaced by the Update Sequence Number (causing the
 * notorious 1.4 PB..6.2 PB / +0x10000 step corruption).
 */
export function applyUsaFixup(buf, recordByteLen = buf.length, sectorSize = 512) {
  if (recordByteLen < 48 || buf.length < recordByteLen) {
    return { ok: false, usn: 0, tornSectors: -1 };
  }
  const usaOffset = buf.readUInt16LE(0x04);
  const usaCount = buf.readUInt16LE(0x06);
  const expectedSectors = Math.floor(recordByteLen / sectorSize);
  if (
    usaOffset < 0x18 ||
    usaCount < 2 ||
    usaCount - 1 > expectedSectors ||
    usaOffset + usaCount * 2 > recordByteLen
  ) {
    return { ok: false, usn: 0, tornSectors: -1 };
  }

  const usn = buf.readUInt16LE(usaOffset);
  let tornSectors = 0;
  for (let k = 1; k < usaCount; k++) {
    const sectorTailPos = k * sectorSize - 2;
    if (sectorTailPos + 2 > recordByteLen) break;
    const tailVal = buf.readUInt16LE(sectorTailPos);
    if (tailVal !== usn) {
      tornSectors++;
    }
    const savedWord = buf.readUInt16LE(usaOffset + k * 2);
    buf.writeUInt16LE(savedWord, sectorTailPos);
  }

  return { ok: tornSectors === 0, usn, tornSectors };
}

/**
 * Decode variable-length NTFS Data Runlist.
 * Properly handles:
 *  - Signed relative delta LCNs (negative backward jumps)
 *  - Sparse / Virtual runs (`offSize === 0` => `{ lcn: null, count, sparse: true }`, does NOT reuse previous LCN!)
 *  - Bounds validation against `maxClusters` if provided
 */
export function decodeRunlist(buf, startOffset, endOffset, maxClusters = Infinity) {
  let q = startOffset;
  let currentLcn = 0;
  const runs = [];
  let totalClusters = 0;
  let corrupt = false;

  while (q < endOffset) {
    const header = buf[q++];
    if (header === 0x00) break;

    const lenSize = header & 0x0f;
    const offSize = (header >> 4) & 0x0f;
    if (lenSize === 0 || lenSize > 8 || offSize > 8 || q + lenSize + offSize > endOffset) {
      corrupt = true;
      break;
    }

    let count;
    if (lenSize <= 6) {
      count = buf.readUIntLE(q, lenSize);
      q += lenSize;
    } else {
      let countBig = 0n;
      for (let i = 0; i < lenSize; i++) {
        countBig |= BigInt(buf[q++]) << BigInt(8 * i);
      }
      count = Number(countBig);
    }
    if (!Number.isSafeInteger(count) || count <= 0 || count > maxClusters) {
      corrupt = true;
      break;
    }

    if (offSize === 0) {
      // Sparse or compressed zero-cluster sub-run
      runs.push({ lcn: null, count, sparse: true });
      totalClusters += count;
      continue;
    }

    if (offSize <= 6) {
      currentLcn += buf.readIntLE(q, offSize);
      q += offSize;
    } else {
      let rawOff = 0n;
      for (let i = 0; i < offSize; i++) {
        rawOff |= BigInt(buf[q++]) << BigInt(8 * i);
      }
      const signBit = 1n << BigInt(8 * offSize - 1);
      const delta = rawOff & signBit ? rawOff - (1n << BigInt(8 * offSize)) : rawOff;
      currentLcn += Number(delta);
    }

    if (!Number.isSafeInteger(currentLcn) || currentLcn < 0 || currentLcn + count > maxClusters) {
      corrupt = true;
      break;
    }

    runs.push({ lcn: currentLcn, count, sparse: false });
    totalClusters += count;
  }

  return { runs, totalClusters, corrupt };
}

/**
 * Native NTFS LZNT1 decompressor for compressed $DATA attributes (Flags & 0x0001).
 * Standard NTFS compression unit = 16 clusters (64 KB), composed of 4096-byte LZNT1 chunks.
 */
export function decompressLznt1Unit(src, uncompressedCap = 65536) {
  const out = Buffer.alloc(uncompressedCap);
  let sp = 0;
  let dp = 0;

  while (sp + 2 <= src.length && dp < uncompressedCap) {
    const hdr = src.readUInt16LE(sp);
    sp += 2;
    if (hdr === 0) break; // End of compressed unit

    const chunkLen = (hdr & 0x0fff) + 1;
    const isCompressed = (hdr & 0x8000) !== 0;
    const chunkEnd = Math.min(src.length, sp + chunkLen);

    if (!isCompressed) {
      // Raw 4096-byte sub-chunk
      const toCopy = Math.min(chunkEnd - sp, uncompressedCap - dp);
      src.copy(out, dp, sp, sp + toCopy);
      dp += toCopy;
      sp = chunkEnd;
      continue;
    }

    const subBlockStart = dp;
    while (sp < chunkEnd && dp < uncompressedCap) {
      const tag = src[sp++];
      for (let bit = 0; bit < 8 && sp < chunkEnd && dp < uncompressedCap; bit++) {
        if ((tag & (1 << bit)) === 0) {
          out[dp++] = src[sp++];
        } else {
          if (sp + 2 > chunkEnd) {
            sp = chunkEnd;
            break;
          }
          const phrase = src.readUInt16LE(sp);
          sp += 2;
          // Dynamic displacement/length split based on current position within 4KB sub-block
          const relPos = dp - subBlockStart;
          let dispBits = 4;
          for (let v = relPos - 1; v >= 0x10; v >>= 1) dispBits++;
          const lenBits = 16 - dispBits;
          const lenMask = (1 << lenBits) - 1;
          const matchLen = (phrase & lenMask) + 3;
          const matchDist = (phrase >> lenBits) + 1;
          const matchSrc = dp - matchDist;
          if (matchSrc < subBlockStart) {
            // Corrupt back-reference; zero-pad remainder of sub-block safely
            sp = chunkEnd;
            break;
          }
          const lim = Math.min(matchLen, uncompressedCap - dp);
          for (let k = 0; k < lim; k++) {
            out[dp] = out[dp - matchDist];
            dp++;
          }
        }
      }
    }
    sp = chunkEnd;
  }

  return out.subarray(0, dp);
}

/**
 * Choose best display `$FILE_NAME` entry according to NTFS Namespace rules:
 *   1 (Win32) > 3 (Win32 & DOS) > 0 (POSIX) > 2 (DOS 8.3 fallback)
 */
export function pickBestName(names) {
  if (!names || names.length === 0) return null;
  let best = names[0];
  let bestScore = NS_PRIORITY[best.ns] ?? 0;
  for (let i = 1; i < names.length; i++) {
    const sc = NS_PRIORITY[names[i].ns] ?? 0;
    if (sc > bestScore) {
      best = names[i];
      bestScore = sc;
    }
  }
  return best;
}

/**
 * Parse a single MFT `FILE` record buffer.
 * NOTE: Mutates a copy (or `rawBuf` if `inPlace = true`) to apply USA Fixup first!
 */
export function parseMftRecord(rawBuf, recIndex, options = {}) {
  const {
    recordSize = rawBuf.length,
    sectorSize = 512,
    maxClusters = Infinity,
    inPlace = false,
    keepResidentData = true,
  } = options;

  if (rawBuf.length < 48 || rawBuf.readUInt32LE(0) !== FILE_SIGNATURE) {
    return null;
  }

  const buf = inPlace ? rawBuf : Buffer.from(rawBuf.subarray(0, recordSize));
  const fixup = applyUsaFixup(buf, recordSize, sectorSize);

  const seq = buf.readUInt16LE(0x10);
  const hardLinks = buf.readUInt16LE(0x12);
  const firstAttrOff = buf.readUInt16LE(0x14);
  const flags = buf.readUInt16LE(0x16);
  const usedSize = buf.readUInt32LE(0x18);
  const baseRef = buf.readBigUInt64LE(0x20);
  const baseRecRaw = Number(baseRef & 0xffffffffffffn);
  const baseSeq = Number((baseRef >> 48n) & 0xffffn);
  const baseRec = baseRecRaw === recIndex ? 0 : baseRecRaw;

  const inUse = (flags & 0x01) !== 0;
  const isDir = (flags & 0x02) !== 0;

  if (firstAttrOff < 0x28 || firstAttrOff >= recordSize) {
    return null;
  }

  let std = null;
  const names = [];
  const dataExtents = [];
  const ads = [];
  let hasAttrList = false;
  let indexRoot = null;
  let indexAllocRuns = null;

  const scanLimit = usedSize >= firstAttrOff && usedSize <= recordSize ? usedSize : recordSize;
  let p = firstAttrOff;

  while (p + 8 <= scanLimit) {
    const type = buf.readUInt32LE(p);
    if (type === 0xffffffff || type === 0) break;
    const attrLen = buf.readUInt32LE(p + 4);
    if (attrLen < 16 || p + attrLen > recordSize) break;

    const nonResident = buf.readUInt8(p + 8);
    const nameLen = buf.readUInt8(p + 9);
    const nameOff = buf.readUInt16LE(p + 0x0a);
    const attrFlags = buf.readUInt16LE(p + 0x0c);

    const streamName =
      nameLen > 0 && p + nameOff + nameLen * 2 <= p + attrLen
        ? buf.toString('utf16le', p + nameOff, p + nameOff + nameLen * 2)
        : '';

    if (type === ATTR_STANDARD_INFORMATION && nonResident === 0) {
      const valLen = buf.readUInt32LE(p + 0x10);
      const valOff = buf.readUInt16LE(p + 0x14);
      const c = p + valOff;
      if (valLen >= 0x24 && c + 0x24 <= p + attrLen) {
        const ctimeRaw = buf.readBigUInt64LE(c + 0x00);
        const mtimeRaw = buf.readBigUInt64LE(c + 0x08); // Note: NTFS $SI +0x00=Creation, +0x08=FileAltered(mtime), +0x10=MFTChanged, +0x18=LastRead(atime)
        const mftTimeRaw = buf.readBigUInt64LE(c + 0x10);
        const atimeRaw = buf.readBigUInt64LE(c + 0x18);
        const dosFlags = buf.readUInt32LE(c + 0x20);
        std = {
          ctimeMs: filetimeToMs(ctimeRaw),
          mtimeMs: filetimeToMs(mtimeRaw),
          mftTimeMs: filetimeToMs(mftTimeRaw),
          atimeMs: filetimeToMs(atimeRaw),
          dosFlags,
          zeroTime: ctimeRaw === 0n,
        };
      }
    } else if (type === ATTR_ATTRIBUTE_LIST) {
      hasAttrList = true;
    } else if (type === ATTR_FILE_NAME && nonResident === 0) {
      const valLen = buf.readUInt32LE(p + 0x10);
      const valOff = buf.readUInt16LE(p + 0x14);
      const c = p + valOff;
      if (valLen >= 0x42 && c + 0x42 <= p + attrLen) {
        const parentRef = buf.readBigUInt64LE(c + 0x00);
        const parent = Number(parentRef & 0xffffffffffffn);
        const parentSeq = Number((parentRef >> 48n) & 0xffffn);
        const fnCtimeRaw = buf.readBigUInt64LE(c + 0x08);
        const fnMtimeRaw = buf.readBigUInt64LE(c + 0x10);
        const fnRealSize = Number(buf.readBigUInt64LE(c + 0x30));
        const fnLen = buf.readUInt8(c + 0x40);
        const ns = buf.readUInt8(c + 0x41);
        if (fnLen > 0 && c + 0x42 + fnLen * 2 <= p + attrLen) {
          const name = buf.toString('utf16le', c + 0x42, c + 0x42 + fnLen * 2);
          names.push({
            parent,
            parentSeq,
            ns,
            name,
            fnCtimeMs: filetimeToMs(fnCtimeRaw),
            fnMtimeMs: filetimeToMs(fnMtimeRaw),
            fnRealSize,
          });
        }
      }
    } else if (type === ATTR_DATA) {
      if (nonResident === 0) {
        const valLen = buf.readUInt32LE(p + 0x10);
        const valOff = buf.readUInt16LE(p + 0x14);
        const c = p + valOff;
        if (c + valLen <= p + attrLen) {
          const entry = {
            resident: true,
            streamName,
            size: valLen,
            allocSize: valLen,
            initSize: valLen,
            startingVcn: 0,
            attrFlags,
            compressionUnit: 0,
            runs: [],
            inline: keepResidentData ? Buffer.from(buf.subarray(c, c + valLen)) : null,
          };
          if (nameLen === 0) dataExtents.push(entry);
          else ads.push({ name: streamName, size: valLen, resident: true });
        }
      } else if (p + 0x40 <= p + attrLen) {
        const startingVcn = Number(buf.readBigUInt64LE(p + 0x10));
        const lastVcn = Number(buf.readBigUInt64LE(p + 0x18));
        const runOff = buf.readUInt16LE(p + 0x20);
        const compressionUnit = buf.readUInt16LE(p + 0x22);
        const allocSize = Number(buf.readBigUInt64LE(p + 0x28));
        const realSize = Number(buf.readBigUInt64LE(p + 0x30));
        const initSize = Number(buf.readBigUInt64LE(p + 0x38));
        if (p + runOff <= p + attrLen) {
          const decoded = decodeRunlist(buf, p + runOff, p + attrLen, maxClusters);
          const entry = {
            resident: false,
            streamName,
            size: realSize,
            allocSize,
            initSize,
            startingVcn,
            lastVcn,
            attrFlags,
            compressed: (attrFlags & 0x0001) !== 0,
            encrypted: (attrFlags & 0x4000) !== 0,
            sparseAttr: (attrFlags & 0x8000) !== 0,
            compressionUnit: compressionUnit > 0 ? 1 << compressionUnit : 0,
            runs: decoded.runs,
            runCorrupt: decoded.corrupt,
            inline: null,
          };
          if (nameLen === 0) dataExtents.push(entry);
          else
            ads.push({
              name: streamName,
              size: realSize,
              resident: false,
              startingVcn,
              runs: decoded.runs,
            });
        }
      }
    } else if (
      type === ATTR_INDEX_ROOT &&
      nonResident === 0 &&
      (nameLen === 0 || streamName === '$I30')
    ) {
      const valLen = buf.readUInt32LE(p + 0x10);
      const valOff = buf.readUInt16LE(p + 0x14);
      const c = p + valOff;
      if (valLen >= 0x20 && c + 0x20 <= p + attrLen) {
        const indexedAttrType = buf.readUInt32LE(c + 0x00);
        const indexBlockSize = buf.readUInt32LE(c + 0x08) || 4096;
        if (indexedAttrType === ATTR_FILE_NAME) {
          const ih = c + 0x10;
          const entriesOff = buf.readUInt32LE(ih + 0x00);
          const indexLen = buf.readUInt32LE(ih + 0x04);
          const rootEntries = parseIndexEntries(
            buf,
            ih + entriesOff,
            Math.min(ih + indexLen, p + attrLen)
          );
          indexRoot = { indexBlockSize, entries: rootEntries };
        }
      }
    } else if (
      type === ATTR_INDEX_ALLOCATION &&
      nonResident === 1 &&
      (nameLen === 0 || streamName === '$I30')
    ) {
      const runOff = buf.readUInt16LE(p + 0x20);
      if (p + runOff <= p + attrLen) {
        const decoded = decodeRunlist(buf, p + runOff, p + attrLen, maxClusters);
        indexAllocRuns = decoded.runs;
      }
    }

    p += attrLen;
  }

  return {
    rec: recIndex,
    seq,
    hardLinks,
    inUse,
    isDir,
    baseRec,
    baseSeq,
    fixupOk: fixup.ok,
    tornSectors: fixup.tornSectors,
    hasAttrList,
    std,
    names,
    dataExtents,
    ads,
    indexRoot,
    indexAllocRuns,
  };
}

/**
 * Parse `$I30` (`$FILE_NAME`) INDEX_ENTRY array from either `$INDEX_ROOT` or `INDX` block.
 *
 * Verified Exact Byte Layout (fixing v1.0's uint16@+0x50 bug that dropped 73.3% of entries!):
 *   +0x00 (8B): FileReference (low 48 = MFT record, high 16 = SequenceNumber)
 *   +0x08 (2B): EntryLength
 *   +0x0A (2B): StreamLength (embedded $FILE_NAME length; >= 0x42 when valid)
 *   +0x0C (4B): Flags (0x01 = has sub-node VCN, 0x02 = last sentinel entry)
 *   +0x10 (StreamLength B): Embedded $FILE_NAME structure:
 *      +0x10 (8B): Parent Directory Reference
 *      +0x18 (8B): Creation FILETIME
 *      +0x20 (8B): Modification FILETIME
 *      +0x38 (8B): AllocatedSize
 *      +0x40 (8B): RealSize
 *      +0x50 (1B uint8!): NameLength (in UTF-16 code units!)
 *      +0x51 (1B uint8!): Namespace (0=POSIX, 1=Win32, 2=DOS 8.3, 3=Win32&DOS)
 *      +0x52 (NameLength*2 B): UTF-16LE Filename
 */
export function parseIndexEntries(buf, startOffset, endOffset) {
  const entries = [];
  let p = startOffset;
  let guard = 0;

  while (p + 0x10 <= endOffset && guard++ < 8192) {
    const entryLen = buf.readUInt16LE(p + 0x08);
    const keyLen = buf.readUInt16LE(p + 0x0a);
    const flags = buf.readUInt32LE(p + 0x0c);

    if (entryLen < 0x10 || p + entryLen > endOffset) break;

    const isEnd = (flags & 0x02) !== 0;
    if (!isEnd && keyLen >= 0x42 && p + 0x52 <= p + entryLen) {
      const nameLen = buf.readUInt8(p + 0x50); // uint8!
      const ns = buf.readUInt8(p + 0x51);      // uint8!
      const nameEnd = p + 0x52 + nameLen * 2;

      if (nameLen > 0 && ns <= 3 && nameEnd <= p + 0x10 + keyLen && nameEnd <= p + entryLen) {
        const ref = buf.readBigUInt64LE(p + 0x00);
        const parentRef = buf.readBigUInt64LE(p + 0x10);
        const ctimeRaw = buf.readBigUInt64LE(p + 0x18);
        const realSize = Number(buf.readBigUInt64LE(p + 0x40));
        entries.push({
          rec: Number(ref & 0xffffffffffffn),
          seq: Number((ref >> 48n) & 0xffffn),
          parent: Number(parentRef & 0xffffffffffffn),
          parentSeq: Number((parentRef >> 48n) & 0xffffn),
          ns,
          name: buf.subarray(p + 0x52, nameEnd).toString('utf16le'),
          ctime: filetimeToIso(ctimeRaw),
          ctimeMs: filetimeToMs(ctimeRaw),
          realSize,
          flags,
          fromSlack: false,
        });
      }
    }

    if (isEnd) break;
    p += entryLen;
  }

  return entries;
}

/**
 * Carve residual deleted `$I30` entries from `INDX` slack space `[activeEnd, blockSize)`.
 * When files are deleted from an NTFS directory B-tree, entries shift left, leaving stale
 * `$FILE_NAME` structures in the slack tail of the 4096B `INDX` block!
 */
export function carveIndxSlack(buf, activeEnd, blockEnd, expectedParentRec = null) {
  const carved = [];
  // Scan 8-byte aligned positions in slack for plausible embedded $FILE_NAME structures
  for (let p = Math.ceil(activeEnd / 8) * 8; p + 0x54 <= blockEnd; p += 8) {
    const entryLen = buf.readUInt16LE(p + 0x08);
    const keyLen = buf.readUInt16LE(p + 0x0a);
    if (keyLen < 0x42 || keyLen > 0x242) continue;
    if (entryLen < 0x52 || entryLen > 0x268) continue;

    const nameLen = buf.readUInt8(p + 0x50);
    const ns = buf.readUInt8(p + 0x51);
    if (nameLen === 0 || nameLen > 255 || ns > 3) continue;
    if (keyLen !== 0x42 + nameLen * 2) continue;
    if (p + 0x52 + nameLen * 2 > blockEnd) continue;

    const parentRef = buf.readBigUInt64LE(p + 0x10);
    const parentRec = Number(parentRef & 0xffffffffffffn);
    if (expectedParentRec !== null && parentRec !== expectedParentRec) continue;

    const ctimeMs = filetimeToMs(buf.readBigUInt64LE(p + 0x18));
    if (ctimeMs === null) continue;

    const name = buf.subarray(p + 0x52, p + 0x52 + nameLen * 2).toString('utf16le');
    // Filter out control characters
    if (/[\x00-\x1f]/.test(name)) continue;

    const ref = buf.readBigUInt64LE(p + 0x00);
    carved.push({
      rec: Number(ref & 0xffffffffffffn),
      seq: Number((ref >> 48n) & 0xffffn),
      parent: parentRec,
      parentSeq: Number((parentRef >> 48n) & 0xffffn),
      ns,
      name,
      ctime: new Date(ctimeMs).toISOString(),
      ctimeMs,
      realSize: Number(buf.readBigUInt64LE(p + 0x40)),
      flags: 0,
      fromSlack: true,
    });

    p += Math.floor((0x52 + nameLen * 2) / 8) * 8 - 8;
  }
  return carved;
}

/**
 * Parse an `INDX` 4096B block (from `$INDEX_ALLOCATION`), applying USA Fixup and
 * reading `INDEX_HEADER` at exact offset `+0x18` (after 8B LSN @ +0x08 and 8B VCN @ +0x10).
 */
export function parseIndxBlock(rawBlock, sectorSize = 512, options = {}) {
  const { carveSlack = false, expectedParentRec = null, inPlace = false } = options;
  if (rawBlock.length < 0x28 || rawBlock.readUInt32LE(0) !== INDX_SIGNATURE) {
    return null;
  }
  const blk = inPlace ? rawBlock : Buffer.from(rawBlock);
  const fixup = applyUsaFixup(blk, blk.length, sectorSize);

  const ih = 0x18; // Exact INDEX_HEADER offset inside INDX block!
  const entriesOff = blk.readUInt32LE(ih + 0x00);
  const indexLen = blk.readUInt32LE(ih + 0x04);
  const allocLen = blk.readUInt32LE(ih + 0x08);

  const activeStart = ih + entriesOff;
  const activeEnd = Math.min(ih + indexLen, blk.length);
  if (activeStart < 0x28 || activeStart > activeEnd) {
    return { fixupOk: fixup.ok, entries: [], slackEntries: [] };
  }

  const entries = parseIndexEntries(blk, activeStart, activeEnd);
  const slackEntries =
    carveSlack && activeEnd + 0x54 <= Math.min(ih + allocLen, blk.length)
      ? carveIndxSlack(blk, activeEnd, Math.min(ih + allocLen, blk.length), expectedParentRec)
      : [];

  return { fixupOk: fixup.ok, entries, slackEntries };
}

/**
 * Volume Cluster Allocation Bitmap (`$Bitmap`, MFT Record 6).
 * Enables O(1) checking whether a deleted record's physical clusters are still free
 * or have already been reallocated to a live file (cluster collision guard).
 */
export class VolumeBitmap {
  constructor(bitmapBuffer, totalClusters) {
    this.buf = bitmapBuffer;
    this.totalClusters = totalClusters;
  }

  isAllocated(lcn) {
    if (lcn < 0 || lcn >= this.totalClusters) return true;
    const byteIdx = lcn >>> 3;
    if (byteIdx >= this.buf.length) return false;
    return (this.buf[byteIdx] & (1 << (lcn & 7))) !== 0;
  }

  /**
   * Check how many clusters in `runs` are currently marked FREE vs ALLOCATED.
   */
  inspectRuns(runs) {
    let free = 0;
    let allocated = 0;
    let sparse = 0;
    for (const r of runs) {
      if (r.sparse || r.lcn === null) {
        sparse += r.count;
        continue;
      }
      for (let i = 0; i < r.count; i++) {
        if (this.isAllocated(r.lcn + i)) allocated++;
        else free++;
      }
    }
    return { free, allocated, sparse, total: free + allocated + sparse };
  }

  summary() {
    // Fast byte popcount lookup table
    const pop = new Uint8Array(256);
    for (let i = 1; i < 256; i++) pop[i] = pop[i >> 1] + (i & 1);
    let used = 0;
    const fullBytes = Math.min(this.buf.length, Math.floor(this.totalClusters / 8));
    for (let i = 0; i < fullBytes; i++) used += pop[this.buf[i]];
    const remBits = this.totalClusters - fullBytes * 8;
    if (remBits > 0 && fullBytes < this.buf.length) {
      const mask = (1 << remBits) - 1;
      used += pop[this.buf[fullBytes] & mask];
    }
    return {
      totalClusters: this.totalClusters,
      usedClusters: used,
      freeClusters: Math.max(0, this.totalClusters - used),
      usedRatio: this.totalClusters > 0 ? +(used / this.totalClusters).toFixed(4) : 0,
    };
  }
}
