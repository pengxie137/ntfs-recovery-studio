// D:\recovery\engine\src\tree-builder.mjs
// Dual-Engine Directory Tree Reconstructor:
//   Mechanism 1: Forward $FILE_NAME.parent graph with Parent Sequence Number verification
//   Mechanism 2: Reverse $INDEX_ROOT + $INDEX_ALLOCATION ($I30 B-Tree & INDX Slack carving)
import {
  parseIndxBlock,
  pickBestName,
} from './ntfs-structures.mjs';

export const ROOT_RECORD_NO = 5;
const MAX_TREE_DEPTH = 64;

/**
 * Mechanism 1: Build forward directory tree and resolve paths for all MFT nodes,
 * verifying `parentSeq` against `parentNode.seq` at every hop so pre-format files
 * whose parent MFT record slot was reused by the new OS are NEVER falsely grafted
 * onto unrelated new-OS directories!
 */
export function buildDirectoryTree(nodes, indexHints = null) {
  const childrenByParent = new Map();
  const pathCache = new Map();

  for (const node of nodes.values()) {
    if (node.rec === ROOT_RECORD_NO) continue;
    const nm = node.primaryName || pickBestName(node.names);
    if (!nm) continue;
    let arr = childrenByParent.get(nm.parent);
    if (!arr) {
      arr = [];
      childrenByParent.set(nm.parent, arr);
    }
    arr.push(node);
  }

  /**
   * Resolve full relative path from root (rec 5 = "") together with provenance link status:
   *   - `VERIFIED`: Reaches root rec 5 with intact sequence chain
   *   - `DELETED_CHAIN`: Reaches root rec 5 through >=1 deleted (`inUse=false`) parent directory
   *   - `INDEX_HEALED`: Reconstructed via $I30 parent index hint
   *   - `ORPHAN_SEQ_MISMATCH`: Ancestor MFT slot was reused by a newer file/dir (`seq` mismatch)
   *   - `ORPHAN_MISSING_PARENT`: Ancestor MFT record unreadable/missing
   */
  function resolvePath(recNo) {
    if (recNo === ROOT_RECORD_NO) {
      return { path: '', rooted: true, linkState: 'VERIFIED', brokenAtRec: null };
    }
    if (pathCache.has(recNo)) return pathCache.get(recNo);

    const parts = [];
    const seen = new Set();
    let curRec = recNo;
    let linkState = 'VERIFIED';
    let brokenAtRec = null;
    let rooted = false;

    for (let depth = 0; depth < MAX_TREE_DEPTH; depth++) {
      if (curRec === ROOT_RECORD_NO) {
        rooted = true;
        break;
      }
      if (seen.has(curRec)) {
        linkState = 'CYCLE_DETECTED';
        brokenAtRec = curRec;
        break;
      }
      seen.add(curRec);

      const node = nodes.get(curRec);
      const hint = indexHints?.get(curRec) || null;
      const nm = node ? node.primaryName || pickBestName(node.names) : null;

      if (!nm && !hint) {
        linkState = 'ORPHAN_MISSING_PARENT';
        brokenAtRec = curRec;
        break;
      }

      const segName = nm ? nm.name : hint.name;
      const parentRec = nm ? nm.parent : hint.parent;
      const expectedParentSeq = nm ? nm.parentSeq : hint.parentSeq;

      parts.push(segName);

      if (parentRec === ROOT_RECORD_NO) {
        rooted = true;
        break;
      }

      const parentNode = nodes.get(parentRec);
      if (!parentNode) {
        // Check if $I30 index hints know about parentRec
        if (indexHints?.has(parentRec)) {
          linkState = 'INDEX_HEALED';
          curRec = parentRec;
          continue;
        }
        linkState = 'ORPHAN_MISSING_PARENT';
        brokenAtRec = parentRec;
        break;
      }

      // Sequence number check:
      //  - Active dir match: parentNode.isDir && parentNode.seq === expectedParentSeq
      //  - Deleted dir match: !parentNode.inUse && (parentNode.seq === expectedParentSeq || parentNode.seq - 1 === expectedParentSeq)
      const activeSeqOk = parentNode.isDir && parentNode.seq === expectedParentSeq;
      const deletedSeqOk =
        !parentNode.inUse &&
        parentNode.isDir &&
        (parentNode.seq === expectedParentSeq || parentNode.seq - 1 === expectedParentSeq);

      if (!activeSeqOk && !deletedSeqOk) {
        linkState = 'ORPHAN_SEQ_MISMATCH';
        brokenAtRec = parentRec;
        break;
      }

      if (!parentNode.inUse && linkState === 'VERIFIED') {
        linkState = 'DELETED_CHAIN';
      }

      curRec = parentRec;
    }

    parts.reverse();
    const res = {
      path: parts.join('\\'),
      rooted,
      linkState,
      brokenAtRec,
    };
    pathCache.set(recNo, res);
    return res;
  }

  return { childrenByParent, resolvePath };
}

/**
 * Read all `$I30` entries (`$INDEX_ROOT` + `$INDEX_ALLOCATION` + optional `INDX` slack)
 * for a single directory MFT record, deduplicating DOS 8.3 short names (`ns === 2`)
 * against long names (`ns === 1 / 3 / 0`) sharing the same `(rec, seq)`.
 */
export function readDirectoryIndex(reader, mapper, dirRecNo, options = {}) {
  const { carveSlack = false } = options;
  const vbr = reader.vbr;
  const rec = mapper.readRecord(reader, dirRecNo, { keepResidentData: false });
  if (!rec || !rec.isDir || !rec.indexRoot) return null;

  const blockSize = rec.indexRoot.indexBlockSize || vbr.indexBlockSize || 4096;
  const rawEntries = [...rec.indexRoot.entries];
  const slackEntries = [];
  let indxBlocksRead = 0;
  let indxFixupErrors = 0;

  if (rec.indexAllocRuns && rec.indexAllocRuns.length > 0) {
    for (const r of rec.indexAllocRuns) {
      if (r.sparse || r.lcn === null) continue;
      const runBytes = r.count * vbr.clusterSize;
      const numBlocks = Math.floor(runBytes / blockSize);
      // Batch read entire contiguous index allocation run at once!
      const runBuf = reader.readAlignedCopy(r.lcn * vbr.clusterSize, numBlocks * blockSize);
      for (let i = 0; i < numBlocks; i++) {
        const slice = runBuf.subarray(i * blockSize, (i + 1) * blockSize);
        const parsed = parseIndxBlock(slice, vbr.bytesPerSector, {
          carveSlack,
          expectedParentRec: dirRecNo,
          inPlace: true,
        });
        if (!parsed) continue;
        indxBlocksRead++;
        if (!parsed.fixupOk) indxFixupErrors++;
        rawEntries.push(...parsed.entries);
        if (parsed.slackEntries.length > 0) {
          slackEntries.push(...parsed.slackEntries);
        }
      }
    }
  }

  // Deduplicate entries by child `rec`: prefer Win32 long name (ns=1 > ns=3 > ns=0 > ns=2)
  // and active entries over slack-carved entries.
  const byChild = new Map();
  const nsRank = { 1: 4, 3: 3, 0: 2, 2: 1 };

  for (const e of [...rawEntries, ...slackEntries]) {
    if (e.rec === dirRecNo || e.rec === ROOT_RECORD_NO || e.name === '.') continue;
    const key = `${e.rec}:${e.seq}:${e.fromSlack ? 1 : 0}`;
    const prev = byChild.get(key);
    if (!prev || (nsRank[e.ns] ?? 0) > (nsRank[prev.ns] ?? 0)) {
      byChild.set(key, e);
    }
  }

  // Also collapse active short+long pairs sharing same rec:seq
  const activeDedup = new Map();
  for (const e of byChild.values()) {
    const baseKey = `${e.rec}:${e.seq}`;
    const prev = activeDedup.get(baseKey);
    if (!prev) {
      activeDedup.set(baseKey, e);
    } else if (prev.fromSlack && !e.fromSlack) {
      activeDedup.set(baseKey, e);
    } else if (prev.fromSlack === e.fromSlack && (nsRank[e.ns] ?? 0) > (nsRank[prev.ns] ?? 0)) {
      activeDedup.set(baseKey, e);
    }
  }

  return {
    dirRec: dirRecNo,
    blockSize,
    indxBlocksRead,
    indxFixupErrors,
    rawCount: rawEntries.length,
    slackCount: slackEntries.length,
    entries: [...activeDedup.values()],
  };
}

/**
 * Mechanism 2: Recursive `$I30` Directory Index Walker & Cross-Validator against `$MFT`.
 *
 * Cross-checks every `$I30` child entry `(e.rec, e.seq, e.name)` against the MFT table
 * (using fragment-accurate `MftMapper` + `nodes`) to classify:
 *   - `DIR_OK`             : Directory valid, sequence matches, child index non-empty
 *   - `DIR_EMPTY_OR_LOST`  : Directory record valid, but its `$I30` index has 0 children
 *   - `FILE_OK`            : Live file, sequence matches
 *   - `DELETED_RECOVERABLE`: MFT record `inUse=false` (or slack-carved) with matching pre-delete sequence
 *   - `REC_REUSED`         : MFT record `seq` != index `e.seq` (record slot overwritten by newer file)
 *   - `MFT_UNREADABLE`     : MFT record slot unreadable or lacks `FILE` signature
 */
export function walkIndexSubtrees(reader, mapper, nodes, roots, options = {}) {
  const { maxDepth = 25, carveSlack = true } = options;
  const visitedDirs = new Set();
  const entries = [];
  const indexHints = new Map();

  const stats = {
    dirsScanned: 0,
    dirsReadable: 0,
    dirEmptyOrLost: 0,
    filesOk: 0,
    deletedRecoverable: 0,
    slackRecovered: 0,
    recReused: 0,
    mftUnreadable: 0,
    indxBlocksRead: 0,
    indxFixupErrors: 0,
  };

  function walk(dirRecNo, prefixPath, depth) {
    if (depth > maxDepth || visitedDirs.has(dirRecNo)) return;
    visitedDirs.add(dirRecNo);

    const idx = readDirectoryIndex(reader, mapper, dirRecNo, { carveSlack });
    if (!idx) return;

    stats.dirsScanned++;
    stats.indxBlocksRead += idx.indxBlocksRead;
    stats.indxFixupErrors += idx.indxFixupErrors;

    for (const e of idx.entries) {
      const childPath = prefixPath ? `${prefixPath}\\${e.name}` : e.name;
      if (e.fromSlack) stats.slackRecovered++;

      if (!indexHints.has(e.rec)) {
        indexHints.set(e.rec, {
          name: e.name,
          parent: dirRecNo,
          parentSeq: e.parentSeq,
          seq: e.seq,
          realSize: e.realSize,
          ctime: e.ctime,
          fromSlack: e.fromSlack,
        });
      }

      const mftNode = nodes.get(e.rec) || mapper.readRecord(reader, e.rec, { keepResidentData: false });
      if (!mftNode) {
        stats.mftUnreadable++;
        entries.push({
          path: childPath,
          rec: e.rec,
          state: 'MFT_UNREADABLE',
          fromSlack: e.fromSlack,
          idxCtime: e.ctime,
          idxSize: e.realSize,
        });
        continue;
      }

      const seqMatchesActive = mftNode.inUse && mftNode.seq === e.seq;
      const seqMatchesDeleted =
        !mftNode.inUse && (mftNode.seq === e.seq || mftNode.seq - 1 === e.seq);

      if (!seqMatchesActive && !seqMatchesDeleted) {
        stats.recReused++;
        entries.push({
          path: childPath,
          rec: e.rec,
          state: 'REC_REUSED',
          seqIdx: e.seq,
          seqMft: mftNode.seq,
          fromSlack: e.fromSlack,
          idxCtime: e.ctime,
          idxSize: e.realSize,
        });
        continue;
      }

      if (!mftNode.inUse) {
        stats.deletedRecoverable++;
        entries.push({
          path: childPath,
          rec: e.rec,
          state: 'DELETED_RECOVERABLE',
          isDir: mftNode.isDir,
          fromSlack: e.fromSlack,
          idxCtime: e.ctime,
          idxSize: e.realSize,
        });
        if (mftNode.isDir) {
          walk(e.rec, childPath, depth + 1);
        }
        continue;
      }

      if (mftNode.isDir) {
        const subIdx = readDirectoryIndex(reader, mapper, e.rec, { carveSlack });
        if (subIdx && subIdx.entries.length > 0) {
          stats.dirsReadable++;
          entries.push({
            path: childPath,
            rec: e.rec,
            state: 'DIR_OK',
            kids: subIdx.entries.length,
            fromSlack: e.fromSlack,
          });
          walk(e.rec, childPath, depth + 1);
        } else {
          stats.dirEmptyOrLost++;
          entries.push({
            path: childPath,
            rec: e.rec,
            state: 'DIR_EMPTY_OR_LOST',
            fromSlack: e.fromSlack,
          });
        }
      } else {
        stats.filesOk++;
        entries.push({
          path: childPath,
          rec: e.rec,
          state: 'FILE_OK',
          ns: e.ns,
          size: e.realSize,
          ctime: e.ctime,
          fromSlack: e.fromSlack,
        });
      }
    }
  }

  for (const r of roots) {
    walk(r.rec, r.path, 0);
  }

  return { stats, entries, indexHints };
}
