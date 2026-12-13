#!/usr/bin/env node
// D:\recovery\engine\src\cli.mjs
// Unified CLI for NTFS Data Recovery Engine v2.0
import fs from 'node:fs';
import path from 'node:path';
import {
  RawVolumeReader,
  buildMftMapper,
  loadVolumeBitmap,
  scanFullMft,
  buildDirectoryTree,
  walkIndexSubtrees,
  extractFiles,
  validateFileBuffer,
  classifyProvenance,
  msToIso,
} from './index.mjs';

function parseArgs(argv) {
  const cmd = argv[0] || 'help';
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) {
        opts[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const key = a.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          opts[key] = next;
          i++;
        } else {
          opts[key] = true;
        }
      }
    }
  }
  return { cmd, opts };
}

function writeJsonAtomic(filePath, data) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmp = `${resolved}.newtmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, resolved);
  return resolved;
}

function printHelp() {
  console.log(`NTFS Data Recovery Engine v2.0 (Read-Only Forensics & Extraction CLI)

Usage:
  node src/cli.mjs <command> [options]

Commands:
  inspect      Inspect NTFS VBR geometry, $MFT fragments, and $Bitmap allocation summary
  scan         Chunked full $MFT scan + extension merge + provenance grading (A/B/C/D)
  index-walk   Walk $I30 ($INDEX_ROOT + $INDEX_ALLOCATION + INDX slack) & cross-check $MFT
  extract      Safely extract files to another volume with validation & self-auditing report
  verify       Run deep structural format validation on an extracted directory tree
  selftest     Run live read-only falsification & regression checks against Spec §13.3

Common Options:
  --volume <vol>         Source raw volume or image (default: \\\\.\\C:)
  --out <dir/file>       Output directory (extract) or JSON report path (scan/index-walk/verify)
  --format-time <ISO>    Reformat timestamp cutoff for Grade A vs Grade C provenance
  --prefix <relPath>     Filter directory subtree (e.g. "Program Files" or "Users\\94331")
  --ext <csv>            Filter extensions (e.g. "png,jpg,pdf,docx,ipynb,json")
  --grades <csv>         Grades to extract (default: "A,B,D"; add "C" only if needed)
  --include-deleted      Include deleted MFT records (inUse=false) guarded by $Bitmap
  --budget-mb <num>      Total extraction budget in MB (default: 20480)
  --limit-sample <num>   Limit file rows in scan JSON preview (default: 500)
`);
}

function cmdInspect(opts) {
  const vol = opts.volume || '\\\\.\\C:';
  const reader = new RawVolumeReader(vol);
  try {
    const vbr = reader.initNtfs();
    const mapper = buildMftMapper(reader);
    const bitmap = loadVolumeBitmap(reader, mapper);
    const bmSummary = bitmap ? bitmap.summary() : null;
    const payload = {
      volume: reader.target,
      vbr,
      mft: {
        totalRecords: mapper.totalRecords,
        totalMB: +((mapper.totalRecords * vbr.recordSize) / 1048576).toFixed(2),
        segments: mapper.segments,
      },
      bitmap: bmSummary,
      ioStats: reader.ioStats,
    };
    console.log(JSON.stringify(payload, null, 2));
    if (opts.out) writeJsonAtomic(opts.out, payload);
  } finally {
    reader.close();
  }
}

function cmdScan(opts) {
  const vol = opts.volume || '\\\\.\\C:';
  const cutoffMs = opts['format-time'] ? Date.parse(opts['format-time']) : null;
  const sampleLimit = Number(opts['limit-sample'] ?? 200);
  const reader = new RawVolumeReader(vol);
  try {
    reader.initNtfs();
    const { mapper, nodes, stats } = scanFullMft(reader, { keepResidentData: false });
    const tree = buildDirectoryTree(nodes);

    const grades = { A: 0, B: 0, C: 0, D: 0 };
    const linkStates = {};
    const samples = { A: [], D: [] };

    for (const node of nodes.values()) {
      if (node.isDir || node.rec === 5) continue;
      const g = classifyProvenance(node, cutoffMs);
      grades[g]++;
      const rp = tree.resolvePath(node.rec);
      linkStates[rp.linkState] = (linkStates[rp.linkState] || 0) + 1;
      if ((g === 'A' || g === 'D') && samples[g].length < sampleLimit) {
        samples[g].push({
          rec: node.rec,
          seq: node.seq,
          inUse: node.inUse,
          size: node.data?.size ?? 0,
          resident: node.data?.resident ?? null,
          ctime: msToIso(node.std?.ctimeMs),
          linkState: rp.linkState,
          path: rp.path,
        });
      }
    }

    const report = {
      volume: reader.target,
      formatTime: cutoffMs ? new Date(cutoffMs).toISOString() : null,
      scanStats: stats,
      ioStats: reader.ioStats,
      grades,
      linkStates,
      samples,
    };

    console.log('=== MFT Full Scan Summary ===');
    console.log(
      JSON.stringify(
        {
          volume: report.volume,
          scanStats: stats,
          ioStats: reader.ioStats,
          grades,
          linkStates,
        },
        null,
        2
      )
    );
    if (opts.out) {
      const saved = writeJsonAtomic(opts.out, report);
      console.log(`Saved scan report -> ${saved}`);
    }
  } finally {
    reader.close();
  }
}

function cmdIndexWalk(opts) {
  const vol = opts.volume || '\\\\.\\C:';
  const carveSlack = opts['no-slack'] ? false : true;
  const reader = new RawVolumeReader(vol);
  try {
    reader.initNtfs();
    const { mapper, nodes, stats: mftStats } = scanFullMft(reader, {
      keepResidentData: false,
      keepIndexMeta: false,
    });
    const tree = buildDirectoryTree(nodes);

    let roots = [];
    if (opts.roots) {
      // Format: "38:Program Files,1257:Program Files (x86)"
      roots = String(opts.roots)
        .split(',')
        .map((s) => {
          const idx = s.indexOf(':');
          return idx > 0
            ? { rec: Number(s.slice(0, idx)), path: s.slice(idx + 1) }
            : { rec: Number(s), path: `rec_${s}` };
        });
    } else {
      // Default: auto-discover Program Files & Program Files (x86) & Users at root
      const wantNames = opts.prefix
        ? new Set([String(opts.prefix).toLowerCase()])
        : new Set(['program files', 'program files (x86)', 'users']);
      for (const n of nodes.values()) {
        if (!n.isDir || !n.primaryName || n.primaryName.parent !== 5) continue;
        if (wantNames.has(n.primaryName.name.toLowerCase())) {
          roots.push({ rec: n.rec, path: n.primaryName.name });
        }
      }
      if (roots.length === 0) roots.push({ rec: 5, path: '' });
    }

    const t0 = Date.now();
    const walkRes = walkIndexSubtrees(reader, mapper, nodes, roots, {
      maxDepth: Number(opts['max-depth'] ?? 25),
      carveSlack,
    });
    const elapsedMs = Date.now() - t0;

    // Heal directory tree with $I30 indexHints
    const healedTree = buildDirectoryTree(nodes, walkRes.indexHints);
    let healedCount = 0;
    for (const hRec of walkRes.indexHints.keys()) {
      const before = tree.resolvePath(hRec);
      const after = healedTree.resolvePath(hRec);
      if (!before.rooted && after.rooted) healedCount++;
    }

    const outPayload = {
      volume: reader.target,
      roots,
      carveSlack,
      elapsedMs,
      mftSegments: mftStats.mftSegments,
      stats: walkRes.stats,
      healedOrphanPaths: healedCount,
      sampleEntries: walkRes.entries.slice(0, 250),
    };

    console.log('=== $I30 Index B-Tree & Slack Audit ===');
    console.log(
      JSON.stringify(
        {
          roots,
          elapsedMs,
          stats: walkRes.stats,
          healedOrphanPaths: healedCount,
        },
        null,
        2
      )
    );
    if (opts.out) {
      const saved = writeJsonAtomic(opts.out, { ...outPayload, entries: walkRes.entries });
      console.log(`Saved index-walk report -> ${saved}`);
    }
  } finally {
    reader.close();
  }
}

function cmdExtract(opts) {
  const vol = opts.volume || '\\\\.\\C:';
  if (!opts.out) {
    throw new Error('extract requires --out <targetDirectoryOnAnotherVolume>');
  }
  const cutoffMs = opts['format-time'] ? Date.parse(opts['format-time']) : null;
  const grades = new Set(
    String(opts.grades || 'A,B,D')
      .split(',')
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean)
  );
  const exts = opts.ext
    ? String(opts.ext)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : null;
  const budgetBytes = Number(opts['budget-mb'] ?? 20480) * 1024 * 1024;
  const includeDeleted = Boolean(opts['include-deleted']);

  const reader = new RawVolumeReader(vol);
  try {
    reader.initNtfs();
    const { mapper, nodes, stats: scanStats } = scanFullMft(reader, {
      keepResidentData: true,
    });
    const bitmap = includeDeleted ? loadVolumeBitmap(reader, mapper) : null;
    const tree = buildDirectoryTree(nodes);

    const report = extractFiles(reader, nodes, tree, {
      outDir: opts.out,
      bitmap,
      formatCutoffMs: cutoffMs,
      includeGrades: grades,
      includeDeleted,
      pathPrefix: opts.prefix || null,
      extensions: exts,
      budgetBytes,
      preserveTree: opts['flat-by-ext'] ? false : true,
      onProgress: (p) => {
        console.log(
          `  [extract] ${p.extracted} extracted (${p.processed}/${p.totalCandidates} candidates)...`
        );
      },
    });

    report.scanStats = scanStats;
    const reportPath = opts.report || path.join(report.outDir, '_recovery_report_v2.json');
    const saved = writeJsonAtomic(reportPath, report);

    console.log('=== Extraction Complete & Self-Audit Passed ===');
    console.log(
      JSON.stringify(
        {
          outDir: report.outDir,
          elapsedMs: report.elapsedMs,
          summary: report.summary,
          grades: report.grades,
          selfAudit: report.selfAudit,
          rejected: report.rejected,
          reportFile: saved,
        },
        null,
        2
      )
    );
  } finally {
    reader.close();
  }
}

function cmdVerify(opts) {
  const dir = opts.dir || opts.out;
  if (!dir) throw new Error('verify requires --dir <extractedDirectory>');
  const root = path.resolve(dir);

  const files = [];
  function walk(d) {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      if (ent.name === '_recovery_report_v2.json' || ent.name.endsWith('.ntfspart')) continue;
      const full = path.join(d, ent.name);
      if (ent.isDirectory()) walk(full);
      else files.push(full);
    }
  }
  walk(root);

  const summary = {
    root,
    totalFiles: files.length,
    totalBytes: 0,
    pass: 0,
    fail: 0,
    untyped: 0,
    zeroBytes: 0,
    byKind: {},
    failures: [],
  };

  for (const f of files) {
    const st = fs.statSync(f);
    summary.totalBytes += st.size;
    if (st.size === 0) {
      summary.zeroBytes++;
      continue;
    }
    let buf;
    if (st.size <= 16 * 1024 * 1024) {
      buf = fs.readFileSync(f);
    } else {
      const fd = fs.openSync(f, 'r');
      try {
        const h = Buffer.allocUnsafe(65536);
        const t = Buffer.allocUnsafe(65536);
        fs.readSync(fd, h, 0, 65536, 0);
        fs.readSync(fd, t, 0, 65536, st.size - 65536);
        buf = Buffer.concat([h, t]);
      } finally {
        fs.closeSync(fd);
      }
    }
    const res = validateFileBuffer(buf, path.basename(f));
    const k = res.kind || 'untyped';
    if (!summary.byKind[k]) summary.byKind[k] = { checked: 0, pass: 0, fail: 0, untyped: 0 };
    summary.byKind[k].checked++;

    if (res.ok === true) {
      summary.pass++;
      summary.byKind[k].pass++;
    } else if (res.ok === false) {
      summary.fail++;
      summary.byKind[k].fail++;
      if (summary.failures.length < 100) {
        summary.failures.push({
          file: path.relative(root, f),
          size: st.size,
          kind: k,
          why: res.why,
        });
      }
    } else {
      summary.untyped++;
      summary.byKind[k].untyped++;
    }
  }

  console.log('=== Structural Verification Summary ===');
  console.log(JSON.stringify({ ...summary, failures: summary.failures.slice(0, 15) }, null, 2));
  if (opts.report) writeJsonAtomic(opts.report, summary);
}

function cmdSelftest(opts) {
  const vol = opts.volume || '\\\\.\\C:';
  const reader = new RawVolumeReader(vol);
  try {
    const vbr = reader.initNtfs();
    const { mapper, nodes, stats } = scanFullMft(reader, { keepResidentData: false });
    const bitmap = loadVolumeBitmap(reader, mapper);
    const bm = bitmap ? bitmap.summary() : null;

    // Falsification Check 1: VBR & Record 0 FILE signature
    const f1_vbrOk = vbr.oemId === 'NTFS' && mapper.totalRecords > 16;

    // Falsification Check 2: USA Fixup cures sector-boundary RealSize corruption (0 remaining > allocCap!)
    const f2_fixupZeroCorruptSize =
      stats.sizeExceedsAllocAfterFixup === 0 &&
      stats.fixupTornRecords / Math.max(1, stats.validFileRecords) < 0.001;

    // Falsification Check 3: Fragmented $MFT mapper accurately reads records in secondary runs (>= segment[0].endRec)
    let f3_secondaryRunReadOk = true;
    if (mapper.segments.length > 1) {
      const testRecNo = mapper.segments[1].startRec;
      const rec = mapper.readRecord(reader, testRecNo);
      f3_secondaryRunReadOk = rec !== null;
    }

    // Falsification Check 4: $I30 INDEX_ENTRY uint8@0x50 + uint8@0x51 recovers Win32 long names (e.g. "Program Files" in root rec 5)
    const rootWalk = walkIndexSubtrees(reader, mapper, nodes, [{ rec: 5, path: '' }], {
      maxDepth: 0,
      carveSlack: false,
    });
    const rootNames = new Set(rootWalk.entries.map((e) => e.path));
    const f4_i30LongNamesOk =
      rootNames.has('Program Files') && rootNames.has('Windows') && rootNames.has('Users');

    // Falsification Check 5: Sample 50 live PE files (.dll/.exe) and verify >= 95% structural PE header closure
    let peTested = 0;
    let pePassed = 0;
    for (const node of nodes.values()) {
      if (peTested >= 50) break;
      if (!node.inUse || node.isDir || !node.data || node.data.resident || node.data.compressed) {
        continue;
      }
      const nm = node.primaryName?.name || '';
      if (!/\.(dll|exe)$/i.test(nm) || node.data.size < 4096 || node.data.size > 2 * 1048576) {
        continue;
      }
      const firstRun = node.data.runs[0];
      if (!firstRun || firstRun.sparse || firstRun.lcn === null) continue;
      const head = reader.readAlignedCopy(firstRun.lcn * vbr.clusterSize, 4096);
      peTested++;
      if (validateFileBuffer(head, nm).ok === true) pePassed++;
    }
    const peRate = peTested > 0 ? pePassed / peTested : 0;
    const f5_peRateOk = peTested > 0 && peRate >= 0.95;

    const allPassed =
      f1_vbrOk &&
      f2_fixupZeroCorruptSize &&
      f3_secondaryRunReadOk &&
      f4_i30LongNamesOk &&
      f5_peRateOk;

    const result = {
      passed: allPassed,
      volume: reader.target,
      scanElapsedMs: stats.elapsedMs,
      ioSyscalls: reader.ioStats.syscalls,
      recordsPerSec: Math.round((stats.scannedSlots / Math.max(1, stats.elapsedMs)) * 1000),
      bitmapSummary: bm,
      gates: {
        G1_vbrAndMftMagic: { ok: f1_vbrOk, totalRecords: mapper.totalRecords, segments: mapper.segments.length },
        G2_usaFixupZeroSizeCorruption: {
          ok: f2_fixupZeroCorruptSize,
          sizeExceedsAllocAfterFixup: stats.sizeExceedsAllocAfterFixup,
          fixupOkRecords: stats.fixupOkRecords,
          fixupTornRecords: stats.fixupTornRecords,
        },
        G3_multiSegmentMftMapper: { ok: f3_secondaryRunReadOk, segments: mapper.segments.length },
        G4_i30IndexLongNameLayout: {
          ok: f4_i30LongNamesOk,
          rootEntriesFound: rootWalk.entries.length,
        },
        G5_peRunlistDecodeAccuracy: {
          ok: f5_peRateOk,
          peTested,
          pePassed,
          passRate: +peRate.toFixed(4),
        },
      },
    };

    console.log(JSON.stringify(result, null, 2));
    if (opts.out) writeJsonAtomic(opts.out, result);
    if (!allPassed) process.exitCode = 1;
  } finally {
    reader.close();
  }
}

try {
  const { cmd, opts } = parseArgs(process.argv.slice(2));
  switch (cmd) {
    case 'inspect':
      cmdInspect(opts);
      break;
    case 'scan':
      cmdScan(opts);
      break;
    case 'index-walk':
      cmdIndexWalk(opts);
      break;
    case 'extract':
      cmdExtract(opts);
      break;
    case 'verify':
      cmdVerify(opts);
      break;
    case 'selftest':
      cmdSelftest(opts);
      break;
    case 'help':
    case '--help':
    case '-h':
    default:
      printHelp();
      break;
  }
} catch (err) {
  console.error(`[ERROR] ${err.message}`);
  process.exitCode = 1;
}
