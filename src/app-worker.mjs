// D:\recovery\engine\src\app-worker.mjs
// Dedicated background Worker Thread hosting the active NTFS volume session,
// hot MFT index, virtual folder hierarchy, RAM file previewer, USN journal, and extraction jobs.
import { parentPort, workerData } from 'node:worker_threads';
import {
  RawVolumeReader,
  listSystemVolumes,
  loadVolumeBitmap,
  scanFullMft,
  buildDirectoryTree,
  walkIndexSubtrees,
  extractFiles,
  inspectAndPreviewNode,
  classifyProvenance,
  msToIso,
  scanUsnJournal,
  carveUnallocatedSpace,
} from './index.mjs';

const cancelView = workerData?.cancelSab ? new Int32Array(workerData.cancelSab) : null;
const isCanceled = () => (cancelView ? Atomics.load(cancelView, 0) === 1 : false);

const CATEGORY_EXTS = {
  doc: new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'md', 'txt', 'csv', 'tsv', 'epub', 'rtf']),
  code: new Set([
    'json', 'ipynb', 'jsonl', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf', 'xml', 'html', 'htm',
    'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'py', 'go', 'rs', 'c', 'h', 'cpp', 'cs', 'java',
    'ps1', 'bat', 'cmd', 'sh', 'sql', 'reg', 'env', 'pem', 'key', 'pub',
  ]),
  image: new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'cur', 'svg', 'psd', 'ai']),
  archive: new Set(['zip', '7z', 'rar', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'zst', 'nupkg', 'whl']),
  db: new Set(['db', 'sqlite', 'sqlite3', 'anki2', 'anki21', 'mdb', 'accdb', 'ldb', 'parquet']),
  media: new Set(['mp4', 'm4v', 'mov', 'mkv', 'avi', 'webm', 'mp3', 'wav', 'flac', 'm4a', 'ogg']),
  pe: new Set(['exe', 'dll', 'sys', 'ocx', 'cpl', 'drv', 'efi', 'scr', 'msi']),
};

function detectCategory(fileName) {
  const dot = fileName.lastIndexOf('.');
  const ext = dot >= 0 ? fileName.slice(dot + 1).toLowerCase() : '';
  for (const [cat, set] of Object.entries(CATEGORY_EXTS)) {
    if (set.has(ext)) return cat;
  }
  return 'other';
}

// Active loaded session state inside worker RAM
let session = {
  reader: null,
  volume: null,
  vbr: null,
  mapper: null,
  bitmap: null,
  bitmapSummary: null,
  nodes: null,
  tree: null,
  scanStats: null,
  formatCutoffMs: null,
  // Compact indexed array of file descriptors for sub-15ms filtering across 700k+ records
  fileIndex: [],
  // Virtual folder tree counts: dirRec -> { rec, name, path, subDirs: [rec...], totalFiles, gradeA, gradeD, totalBytes }
  dirMeta: new Map(),
  rootDirRecs: [],
  specialCounts: { recycleBin: 0, deleted: 0, orphanMismatch: 0, resident: 0 },
};

function closeSession() {
  if (session.reader) {
    try {
      session.reader.close();
    } catch {}
  }
  session = {
    reader: null,
    volume: null,
    vbr: null,
    mapper: null,
    bitmap: null,
    bitmapSummary: null,
    nodes: null,
    tree: null,
    scanStats: null,
    formatCutoffMs: null,
    fileIndex: [],
    dirMeta: new Map(),
    rootDirRecs: [],
    specialCounts: { recycleBin: 0, deleted: 0, orphanMismatch: 0, resident: 0 },
  };
}

function emitProgress(phase, detail) {
  parentPort.postMessage({ type: 'progress', phase, detail });
}

function rebuildIndexAndGrades(cutoffMs) {
  session.formatCutoffMs = cutoffMs;
  const { nodes, tree } = session;
  const fileIndex = [];
  const dirMeta = new Map();
  const rootDirRecs = [];
  const special = { recycleBin: 0, deleted: 0, orphanMismatch: 0, resident: 0 };
  const grades = { A: 0, B: 0, C: 0, D: 0 };
  const categories = { doc: 0, code: 0, image: 0, archive: 0, db: 0, media: 0, pe: 0, other: 0 };

  // Initialize directory descriptors
  dirMeta.set(5, {
    rec: 5,
    name: session.volume || 'ROOT',
    path: '',
    parent: null,
    inUse: true,
    subDirs: [],
    directFiles: 0,
    subtreeFiles: 0,
    subtreeGradeA: 0,
    subtreeGradeD: 0,
    subtreeBytes: 0,
  });

  for (const node of nodes.values()) {
    if (!node.isDir || node.rec === 5) continue;
    const rp = tree.resolvePath(node.rec);
    const nm = node.primaryName?.name || `dir_${node.rec}`;
    dirMeta.set(node.rec, {
      rec: node.rec,
      name: nm,
      path: rp.path,
      rooted: rp.rooted && rp.linkState !== 'ORPHAN_SEQ_MISMATCH',
      parent: node.primaryName?.parent ?? null,
      inUse: node.inUse,
      subDirs: [],
      directFiles: 0,
      subtreeFiles: 0,
      subtreeGradeA: 0,
      subtreeGradeD: 0,
      subtreeBytes: 0,
    });
  }

  for (const dm of dirMeta.values()) {
    if (dm.rec === 5) continue;
    if (dm.rooted && dm.parent === 5) {
      rootDirRecs.push(dm.rec);
      dirMeta.get(5).subDirs.push(dm.rec);
    } else if (dm.rooted && dm.parent !== null && dirMeta.has(dm.parent)) {
      dirMeta.get(dm.parent).subDirs.push(dm.rec);
    }
  }

  // Sort child directories alphabetically
  for (const dm of dirMeta.values()) {
    dm.subDirs.sort((a, b) =>
      (dirMeta.get(a)?.name || '').localeCompare(dirMeta.get(b)?.name || '', 'zh-CN')
    );
  }
  rootDirRecs.sort((a, b) =>
    (dirMeta.get(a)?.name || '').localeCompare(dirMeta.get(b)?.name || '', 'zh-CN')
  );

  // Build compact file index & propagate counts up directory ancestors
  for (const node of nodes.values()) {
    if (node.isDir || node.rec === 5) continue;
    const grade = classifyProvenance(node, cutoffMs);
    grades[grade]++;

    const rp = tree.resolvePath(node.rec);
    const rawName = node.primaryName?.name || `rec_${node.rec}.bin`;
    const displayName = node.recycleMeta?.originalName || rawName;
    const displayPath = node.recycleMeta?.originalPath
      ? node.recycleMeta.originalPath
      : rp.path;
    const dot = displayName.lastIndexOf('.');
    const ext = dot >= 0 ? displayName.slice(dot + 1).toLowerCase() : '';
    const cat = detectCategory(displayName);
    categories[cat]++;

    const size = node.data?.size ?? 0;
    const resident = Boolean(node.data?.resident);
    const compressed = Boolean(node.data?.compressed);
    const isRecycle = Boolean(node.recycleMeta);
    const isOrphanMismatch = !rp.rooted || rp.linkState === 'ORPHAN_SEQ_MISMATCH';

    if (isRecycle) special.recycleBin++;
    if (!node.inUse) special.deleted++;
    if (isOrphanMismatch) special.orphanMismatch++;
    if (resident && size > 0) special.resident++;

    const parentRec = node.primaryName?.parent ?? null;
    if (!isOrphanMismatch && parentRec !== null && dirMeta.has(parentRec)) {
      dirMeta.get(parentRec).directFiles++;
      // Walk up ancestors to accumulate subtree statistics
      let cur = parentRec;
      let hop = 0;
      while (cur !== null && dirMeta.has(cur) && hop++ < 48) {
        const d = dirMeta.get(cur);
        d.subtreeFiles++;
        if (grade === 'A') d.subtreeGradeA++;
        if (grade === 'D') d.subtreeGradeD++;
        if (size > 0 && size < 1e13) d.subtreeBytes += size;
        if (cur === 5) break;
        cur = d.parent;
      }
    }

    const ctimeMs = node.std?.ctimeMs ?? node.primaryName?.fnCtimeMs ?? null;
    const mtimeMs = node.std?.mtimeMs ?? node.primaryName?.fnMtimeMs ?? null;

    fileIndex.push({
      rec: node.rec,
      seq: node.seq,
      parentRec,
      inUse: node.inUse,
      grade,
      cat,
      ext,
      name: displayName,
      rawName,
      path: displayPath,
      relPath: rp.path,
      pathLower: displayPath.toLowerCase(),
      linkState: rp.linkState,
      isRecycle,
      deletedAtIso: node.recycleMeta?.deletedAtIso || null,
      isOrphanMismatch,
      size,
      resident,
      compressed,
      ctimeMs,
      mtimeMs,
    });
  }

  session.fileIndex = fileIndex;
  session.dirMeta = dirMeta;
  session.rootDirRecs = rootDirRecs;
  session.specialCounts = special;

  // Auto-detect OS install / reformat anchor timestamp from `\Windows\System32` MFT record ctime
  let detectedOsInstallMs = null;
  for (const dm of dirMeta.values()) {
    if (dm.rooted && dm.path.toLowerCase() === 'windows\\system32') {
      const wNode = nodes.get(dm.rec);
      const ms = wNode?.std?.ctimeMs ?? null;
      if (ms !== null) {
        // Subtract 10 minutes tolerance before System32 creation during Windows Setup
        detectedOsInstallMs = ms - 10 * 60 * 1000;
      }
      break;
    }
  }

  return {
    volume: session.volume,
    vbr: session.vbr,
    scanStats: session.scanStats,
    bitmapSummary: session.bitmapSummary,
    formatTime: msToIso(cutoffMs),
    suggestedFormatTime: msToIso(detectedOsInstallMs),
    totalIndexedFiles: fileIndex.length,
    grades,
    categories,
    specialCounts: special,
  };
}

function queryFiles(params = {}) {
  const {
    virtualFolder = null, // 'ALL' | 'RECYCLE' | 'DELETED' | 'ORPHAN' | 'RESIDENT'
    dirRec = null,
    recursive = true,
    search = '',
    grades = null, // e.g. ['A','D']
    category = null,
    ext = '',
    minSize = null,
    maxSize = null,
    sortBy = 'ctimeDesc',
    page = 1,
    pageSize = 100,
    exportIdsOnly = false,
  } = params;

  const gradeSet = Array.isArray(grades) && grades.length > 0 ? new Set(grades) : null;
  const kw = String(search || '').trim().toLowerCase();
  const extClean = String(ext || '').trim().replace(/^\./, '').toLowerCase();

  let dirPrefixLower = null;
  const targetDirRec = dirRec !== null && dirRec !== undefined && dirRec !== '' ? Number(dirRec) : null;
  if (targetDirRec !== null && targetDirRec !== 5 && session.dirMeta.has(targetDirRec)) {
    dirPrefixLower = session.dirMeta.get(targetDirRec).path.toLowerCase();
  }

  const matched = [];
  let totalMatchedBytes = 0;

  for (let i = 0; i < session.fileIndex.length; i++) {
    const f = session.fileIndex[i];

    if (virtualFolder === 'RECYCLE' && !f.isRecycle) continue;
    if (virtualFolder === 'DELETED' && f.inUse) continue;
    if (virtualFolder === 'ORPHAN' && !f.isOrphanMismatch) continue;
    if (virtualFolder === 'RESIDENT' && (!f.resident || f.size <= 0)) continue;

    if (targetDirRec !== null && !virtualFolder) {
      if (!recursive) {
        if (f.parentRec !== targetDirRec) continue;
      } else if (targetDirRec !== 5 && dirPrefixLower) {
        const rpLow = f.relPath.toLowerCase();
        if (!rpLow.startsWith(dirPrefixLower + '\\')) continue;
      }
    }

    if (gradeSet && !gradeSet.has(f.grade)) continue;
    if (category && category !== 'all' && f.cat !== category) continue;
    if (extClean && f.ext !== extClean) continue;
    if (minSize !== null && minSize !== '' && f.size < Number(minSize)) continue;
    if (maxSize !== null && maxSize !== '' && f.size > Number(maxSize)) continue;
    if (kw && !f.pathLower.includes(kw)) continue;

    matched.push(f);
    if (f.size > 0) totalMatchedBytes += f.size;
  }

  // Sort
  matched.sort((a, b) => {
    switch (sortBy) {
      case 'sizeDesc':
        return b.size - a.size;
      case 'sizeAsc':
        return a.size - b.size;
      case 'ctimeAsc':
        return (a.ctimeMs ?? Infinity) - (b.ctimeMs ?? Infinity);
      case 'nameAsc':
        return a.name.localeCompare(b.name, 'zh-CN');
      case 'ctimeDesc':
      default:
        return (b.ctimeMs ?? -Infinity) - (a.ctimeMs ?? -Infinity);
    }
  });

  if (exportIdsOnly) {
    return {
      total: matched.length,
      totalBytes: totalMatchedBytes,
      recs: matched.slice(0, 100000).map((f) => f.rec),
    };
  }

  const p = Math.max(1, Number(page) || 1);
  const ps = Math.min(500, Math.max(20, Number(pageSize) || 100));
  const slice = matched.slice((p - 1) * ps, p * ps).map((f) => ({
    rec: f.rec,
    seq: f.seq,
    inUse: f.inUse,
    grade: f.grade,
    cat: f.cat,
    ext: f.ext,
    name: f.name,
    rawName: f.rawName,
    path: f.path,
    linkState: f.linkState,
    isRecycle: f.isRecycle,
    deletedAtIso: f.deletedAtIso,
    size: f.size,
    resident: f.resident,
    compressed: f.compressed,
    ctime: msToIso(f.ctimeMs),
    mtime: msToIso(f.mtimeMs),
  }));

  return {
    total: matched.length,
    totalBytes: totalMatchedBytes,
    page: p,
    pageSize: ps,
    totalPages: Math.max(1, Math.ceil(matched.length / ps)),
    items: slice,
  };
}

function browseTreeChildren(parentDirRec = 5) {
  const rec = Number(parentDirRec ?? 5);
  const dm = session.dirMeta.get(rec);
  if (!dm) return [];
  return dm.subDirs.map((cid) => {
    const c = session.dirMeta.get(cid);
    return {
      rec: c.rec,
      name: c.name,
      path: c.path,
      inUse: c.inUse,
      hasSubDirs: c.subDirs.length > 0,
      subDirCount: c.subDirs.length,
      directFiles: c.directFiles,
      subtreeFiles: c.subtreeFiles,
      subtreeGradeA: c.subtreeGradeA,
      subtreeGradeD: c.subtreeGradeD,
      subtreeBytes: c.subtreeBytes,
    };
  });
}

parentPort.on('message', async (msg) => {
  const { id, action, payload } = msg;
  const replyOk = (data) => parentPort.postMessage({ type: 'response', id, ok: true, data });
  const replyErr = (err) =>
    parentPort.postMessage({
      type: 'response',
      id,
      ok: false,
      error: err?.message || String(err),
    });

  try {
    switch (action) {
      case 'list_volumes': {
        replyOk(listSystemVolumes());
        break;
      }

      case 'scan_volume': {
        closeSession();
        const vol = payload.volume || '\\\\.\\C:';
        const cutoffMs = payload.formatTime ? Date.parse(payload.formatTime) : null;

        emitProgress('scan', { step: 'opening', message: `只读打开原始卷 ${vol}...`, percent: 2 });
        const reader = new RawVolumeReader(vol);
        const vbr = reader.initNtfs();

        let lastEmit = 0;
        const { mapper, nodes, stats } = scanFullMft(reader, {
          keepResidentData: true,
          onProgress: ({ scanned, total }) => {
            const now = Date.now();
            if (now - lastEmit > 120 || scanned === total) {
              lastEmit = now;
              const pct = Math.min(82, Math.round((scanned / Math.max(1, total)) * 80) + 2);
              emitProgress('scan', {
                step: 'mft',
                scanned,
                total,
                percent: pct,
                message: `4MB 分块扫描 $MFT (${scanned.toLocaleString()} / ${total.toLocaleString()})...`,
              });
            }
          },
        });

        emitProgress('scan', { step: 'bitmap', percent: 86, message: '加载 $Bitmap (记录 6) 簇分配位图...' });
        const bitmap = loadVolumeBitmap(reader, mapper);
        const bitmapSummary = bitmap ? bitmap.summary() : null;

        emitProgress('scan', { step: 'tree', percent: 92, message: '校验父序列号重建目录树与 A/B/C/D 分级索引...' });
        const tree = buildDirectoryTree(nodes);

        session.reader = reader;
        session.volume = reader.target;
        session.vbr = vbr;
        session.mapper = mapper;
        session.bitmap = bitmap;
        session.bitmapSummary = bitmapSummary;
        session.nodes = nodes;
        session.tree = tree;
        session.scanStats = stats;

        const summary = rebuildIndexAndGrades(Number.isFinite(cutoffMs) ? cutoffMs : null);
        emitProgress('scan', { step: 'done', percent: 100, message: '全盘 MFT 扫描与索引就绪' });
        replyOk(summary);
        break;
      }

      case 'regrade_cutoff': {
        if (!session.nodes) throw new Error('请先扫描目标卷');
        const cutoffMs = payload.formatTime ? Date.parse(payload.formatTime) : null;
        replyOk(rebuildIndexAndGrades(Number.isFinite(cutoffMs) ? cutoffMs : null));
        break;
      }

      case 'session_status': {
        if (!session.nodes) {
          replyOk({ loaded: false });
        } else {
          replyOk({
            loaded: true,
            volume: session.volume,
            vbr: session.vbr,
            scanStats: session.scanStats,
            bitmapSummary: session.bitmapSummary,
            formatTime: msToIso(session.formatCutoffMs),
            totalIndexedFiles: session.fileIndex.length,
            specialCounts: session.specialCounts,
          });
        }
        break;
      }

      case 'browse_tree': {
        if (!session.nodes) throw new Error('请先扫描目标卷');
        replyOk(browseTreeChildren(payload?.parentRec ?? 5));
        break;
      }

      case 'query_files': {
        if (!session.nodes) throw new Error('请先扫描目标卷');
        replyOk(queryFiles(payload || {}));
        break;
      }

      case 'preview_file': {
        if (!session.reader || !session.nodes) throw new Error('请先扫描目标卷');
        const recNo = Number(payload.rec);
        const node = session.nodes.get(recNo);
        if (!node) throw new Error(`找不到 MFT 记录 #${recNo}`);
        const pv = inspectAndPreviewNode(session.reader, node, session.bitmap);
        const rp = session.tree.resolvePath(recNo);
        pv.resolvedPath = node.recycleMeta?.originalPath || rp.path;
        pv.linkState = rp.linkState;
        pv.grade = classifyProvenance(node, session.formatCutoffMs);
        pv.ctime = msToIso(node.std?.ctimeMs);
        pv.mtime = msToIso(node.std?.mtimeMs);
        replyOk(pv);
        break;
      }

      case 'scan_usn': {
        if (!session.reader || !session.nodes) throw new Error('请先扫描目标卷');
        emitProgress('usn', { percent: 30, message: '读取 $Extend\\$UsnJrnl:$J 尾部物理簇...' });
        const res = scanUsnJournal(session.reader, session.mapper, session.nodes, session.tree, {
          tailBytes: Number(payload?.tailMB || 16) * 1048576,
          maxEvents: Number(payload?.maxEvents || 600),
        });
        emitProgress('usn', { percent: 100, message: `解析完成，共 ${res.events.length} 条删除/重命名记录` });
        replyOk(res);
        break;
      }

      case 'index_walk': {
        if (!session.reader || !session.nodes) throw new Error('请先扫描目标卷');
        const dirRec = Number(payload?.dirRec ?? 5);
        const dm = session.dirMeta.get(dirRec);
        const rootPath = dm ? dm.path : '';
        emitProgress('index', { percent: 25, message: `递归解析 #${dirRec} ($I30 + INDX Slack)...` });
        const walkRes = walkIndexSubtrees(
          session.reader,
          session.mapper,
          session.nodes,
          [{ rec: dirRec, path: rootPath }],
          { maxDepth: Number(payload?.maxDepth ?? 15), carveSlack: true }
        );
        emitProgress('index', { percent: 100, message: '$I30 索引与残余区核验完成' });
        replyOk({
          dirRec,
          rootPath,
          stats: walkRes.stats,
          entries: walkRes.entries.slice(0, 1000),
        });
        break;
      }

      case 'extract_files': {
        if (!session.reader || !session.nodes) throw new Error('请先扫描目标卷');
        const {
          outDir,
          selectedRecs = null,
          grades = ['A', 'B', 'D'],
          includeDeleted = true,
          pathPrefix = null,
          extensions = null,
          budgetMB = 20480,
          preserveTree = true,
        } = payload;

        const tStart = Date.now();
        emitProgress('extract', {
          percent: 1,
          message: `校验目标盘安全栅栏并准备抽取至 ${outDir}...`,
        });

        const report = extractFiles(session.reader, session.nodes, session.tree, {
          outDir,
          bitmap: session.bitmap,
          formatCutoffMs: session.formatCutoffMs,
          includeGrades: new Set(grades),
          includeDeleted,
          pathPrefix: pathPrefix || null,
          extensions: extensions || null,
          selectedRecs: Array.isArray(selectedRecs) && selectedRecs.length > 0 ? new Set(selectedRecs.map(Number)) : null,
          budgetBytes: Number(budgetMB || 20480) * 1048576,
          preserveTree,
          shouldCancel: isCanceled,
          onProgress: (p) => {
            const elapsedSec = Math.max(0.1, (Date.now() - tStart) / 1000);
            const mbPerSec = +((p.extractedBytes / 1048576) / elapsedSec).toFixed(1);
            const pct = Math.min(99, Math.round((p.processed / Math.max(1, p.totalCandidates)) * 100));
            emitProgress('extract', {
              percent: pct,
              extracted: p.extracted,
              processed: p.processed,
              totalCandidates: p.totalCandidates,
              extractedMB: +(p.extractedBytes / 1048576).toFixed(1),
              mbPerSec,
              currentFile: p.currentFile,
              message: `已提取 ${p.extracted} 个文件 (${(p.extractedBytes / 1048576).toFixed(1)} MB · ${mbPerSec} MB/s)`,
            });
          },
        });

        emitProgress('extract', {
          percent: 100,
          message: report.canceled ? '抽取已由用户中止' : '抽取与完整性对账全部完成',
        });
        // Trim full file rows in IPC response if huge while keeping summary + top 300 rows
        replyOk({
          ...report,
          filesTotalCount: report.files.length,
          files: report.files.slice(0, 300),
        });
        break;
      }

      case 'carve_free': {
        if (!session.reader) throw new Error('请先扫描目标卷');
        const res = carveUnallocatedSpace(session.reader, session.bitmap, {
          outDir: payload.outDir,
          startLcn: Number(payload.startLcn || 0),
          maxScanMB: Number(payload.maxScanMB || 512),
          maxFiles: Number(payload.maxFiles || 200),
          shouldCancel: isCanceled,
          onProgress: (p) => {
            const pct = Math.min(99, Math.round((p.scannedMB / Math.max(1, p.targetMB)) * 100));
            emitProgress('carve', {
              percent: pct,
              ...p,
              message: `空闲簇签名雕刻: 已扫 ${p.scannedMB}/${p.targetMB} MB · 命中 ${p.carvedCount} 个文件`,
            });
          },
        });
        emitProgress('carve', { percent: 100, message: `空闲簇雕刻完成，共恢复 ${res.carvedCount} 个文件` });
        replyOk(res);
        break;
      }

      default:
        throw new Error(`Unknown worker action: ${action}`);
    }
  } catch (err) {
    replyErr(err);
  }
});
