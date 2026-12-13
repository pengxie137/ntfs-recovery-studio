// D:\recovery\engine\test\engine.test.mjs
// Deterministic unit & synthetic NTFS image tests covering all P0-P3 & v2.0 edge cases.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  assertSafeOutputTarget,
  RawVolumeReader,
  applyUsaFixup,
  decodeRunlist,
  decompressLznt1Unit,
  parseMftRecord,
  parseIndxBlock,
  VolumeBitmap,
  scanFullMft,
  buildDirectoryTree,
  extractFiles,
  validateFileBuffer,
  crc32,
  parseRecycleBinIBuffer,
  parseUsnBuffer,
  USN_REASON_FILE_DELETE,
  carveUnallocatedSpace,
} from '../src/index.mjs';

function applyForwardUsa(buf, usaOff, usn, sectorSize = 512) {
  const sectors = Math.floor(buf.length / sectorSize);
  buf.writeUInt16LE(usaOff, 0x04);
  buf.writeUInt16LE(sectors + 1, 0x06);
  buf.writeUInt16LE(usn, usaOff);
  for (let k = 1; k <= sectors; k++) {
    const pos = k * sectorSize - 2;
    buf.writeUInt16LE(buf.readUInt16LE(pos), usaOff + k * 2);
    buf.writeUInt16LE(usn, pos);
  }
}

test('T1: Safety fence strictly blocks writing onto source volume', () => {
  assert.throws(
    () => assertSafeOutputTarget('\\\\.\\C:', 'C:\\temp_recovery_out'),
    /SAFETY_FENCE/
  );
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ntfs-fence-'));
  try {
    // Source volume Z: != temp drive => allowed
    const okPath = assertSafeOutputTarget('\\\\.\\Z:', tmp);
    assert.equal(okPath, path.resolve(tmp));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('T2: FILE USA Fixup cures 0x1FE sector-boundary RealSize 1.6 PB corruption', () => {
  const rec = Buffer.alloc(1024);
  rec.write('FILE', 0, 'latin1');
  rec.writeUInt16LE(7, 0x10); // seq
  rec.writeUInt16LE(0x1c8, 0x14); // FirstAttributeOffset = 0x1C8 => RealSize at 0x1C8 + 0x30 = 0x1F8..0x1FF!
  rec.writeUInt16LE(0x0001, 0x16); // inUse = 1
  rec.writeUInt32LE(0x230, 0x18); // UsedSize

  // Write non-resident $DATA attribute at 0x1C8 so RealSize spans 0x1F8..0x1FF (crossing 0x1FE..0x1FF!)
  const p = 0x1c8;
  rec.writeUInt32LE(0x80, p + 0x00); // $DATA
  rec.writeUInt32LE(0x50, p + 0x04); // Length
  rec.writeUInt8(1, p + 0x08); // NonResident = 1
  rec.writeUInt8(0, p + 0x09); // NameLength = 0
  rec.writeUInt16LE(0x40, p + 0x20); // RunlistOffset
  rec.writeBigUInt64LE(4096n, p + 0x28); // AllocSize = 4096
  rec.writeBigUInt64LE(612n, p + 0x30); // True RealSize = 612 bytes!
  rec.writeBigUInt64LE(612n, p + 0x38); // InitSize = 612
  // Simple run: 1 cluster at LCN +0x20 => header 0x11, count 0x01, offset 0x20, end 0x00
  rec[p + 0x40] = 0x11;
  rec[p + 0x41] = 0x01;
  rec[p + 0x42] = 0x20;
  rec[p + 0x43] = 0x00;
  rec.writeUInt32LE(0xffffffff, p + 0x50);

  // Simulate NTFS writing record to disk with USN = 0x0006 at 0x1FE..0x1FF
  applyForwardUsa(rec, 0x30, 0x0006, 512);

  // Verify raw un-fixed RealSize has the exact 1.6 PB bug (0x0006 << 48 | 612 = 1688849860264548)!
  assert.equal(rec.readBigUInt64LE(p + 0x30), 1688849860264548n);

  // Now parse through parseMftRecord (which applies USA Fixup!)
  const parsed = parseMftRecord(rec, 29965, { recordSize: 1024, sectorSize: 512 });
  assert.ok(parsed);
  assert.equal(parsed.fixupOk, true);
  assert.equal(parsed.dataExtents[0].size, 612);
});

test('T3: Runlist decoder handles positive, negative delta, and sparse (offSize=0) runs', () => {
  // Run 1: count=4, delta=+100 (0x64, 1 byte positive) => LCN 100
  // Run 2: count=2, sparse (offSize=0 => header 0x01, count=0x02) => LCN null (must NOT reuse 100!)
  // Run 3: count=3, delta=-20 (0xEC, 1 byte signed negative) => LCN 100 - 20 = 80
  const buf = Buffer.from([
    0x11, 0x04, 0x64,
    0x01, 0x02,
    0x11, 0x03, 0xec,
    0x00,
  ]);
  const res = decodeRunlist(buf, 0, buf.length, 1000);
  assert.equal(res.corrupt, false);
  assert.deepEqual(res.runs, [
    { lcn: 100, count: 4, sparse: false },
    { lcn: null, count: 2, sparse: true },
    { lcn: 80, count: 3, sparse: false },
  ]);
});

test('T4: Native LZNT1 decompressor restores compressed text blocks', () => {
  // Construct a compressed LZNT1 sub-chunk:
  // Literals 'A','B','C','D' (tag bit=0), then back-ref match dist=4, len=8 ('ABCDABCD') (tag bit=1)
  // At relPos = 4 (< 0x10), dispBits = 4, lenBits = 12 => phrase = ((4-1) << 12) | (8-3) = 0x3005
  const payload = Buffer.from([
    0x10, // tag: bits 0..3 = 0 (4 literals), bit 4 = 1 (1 phrase)
    0x41, 0x42, 0x43, 0x44, // 'ABCD'
    0x05, 0x30, // phrase 0x3005 LE
  ]);
  const hdr = 0x8000 | (payload.length - 1);
  const compUnit = Buffer.alloc(2 + payload.length + 2);
  compUnit.writeUInt16LE(hdr, 0);
  payload.copy(compUnit, 2);
  compUnit.writeUInt16LE(0, 2 + payload.length);

  const out = decompressLznt1Unit(compUnit, 4096);
  assert.equal(out.toString('latin1'), 'ABCDABCDABCD');
});

test('T5: INDX parser decodes uint8@0x50 NameLength + uint8@0x51 Namespace (ns=1) & carves slack', () => {
  const blk = Buffer.alloc(4096);
  blk.write('INDX', 0, 'latin1');
  // INDEX_HEADER at +0x18
  const ih = 0x18;
  const entriesOff = 0x28; // starts at 0x18 + 0x28 = 0x40
  const e1Pos = ih + entriesOff; // 0x40

  // Active Entry 1: "Common Files" (12 chars, ns = 1 Win32!)
  const name1 = Buffer.from('Common Files', 'utf16le');
  const keyLen1 = 0x42 + name1.length;
  const entryLen1 = Math.ceil((0x10 + keyLen1) / 8) * 8;
  blk.writeBigUInt64LE((2n << 48n) | 39n, e1Pos + 0x00); // rec=39, seq=2
  blk.writeUInt16LE(entryLen1, e1Pos + 0x08);
  blk.writeUInt16LE(keyLen1, e1Pos + 0x0a);
  blk.writeUInt32LE(0, e1Pos + 0x0c);
  blk.writeBigUInt64LE((1n << 48n) | 38n, e1Pos + 0x10); // parent=38
  blk.writeBigUInt64LE(133500000000000000n, e1Pos + 0x18); // valid FILETIME
  blk.writeUInt8(12, e1Pos + 0x50); // NameLength = 12 (uint8!)
  blk.writeUInt8(1, e1Pos + 0x51);  // Namespace = 1 (Win32! Old uint16 reader would read 0x010C = 268 and fail!)
  name1.copy(blk, e1Pos + 0x52);

  // Active Entry 2: Sentinel end entry (flags = 0x02)
  const e2Pos = e1Pos + entryLen1;
  blk.writeUInt16LE(0x10, e2Pos + 0x08);
  blk.writeUInt32LE(0x02, e2Pos + 0x0c);
  const activeEnd = e2Pos + 0x10;

  // Slack Entry after activeEnd: deleted "SecretNote.md" (13 chars, ns = 1)
  const sPos = Math.ceil((activeEnd + 16) / 8) * 8;
  const sName = Buffer.from('SecretNote.md', 'utf16le');
  const sKeyLen = 0x42 + sName.length;
  const sEntryLen = Math.ceil((0x10 + sKeyLen) / 8) * 8;
  blk.writeBigUInt64LE((4n << 48n) | 501n, sPos + 0x00);
  blk.writeUInt16LE(sEntryLen, sPos + 0x08);
  blk.writeUInt16LE(sKeyLen, sPos + 0x0a);
  blk.writeBigUInt64LE((1n << 48n) | 38n, sPos + 0x10);
  blk.writeBigUInt64LE(133500000000000000n, sPos + 0x18);
  blk.writeBigUInt64LE(2048n, sPos + 0x40);
  blk.writeUInt8(13, sPos + 0x50);
  blk.writeUInt8(1, sPos + 0x51);
  sName.copy(blk, sPos + 0x52);

  blk.writeUInt32LE(entriesOff, ih + 0x00);
  blk.writeUInt32LE(activeEnd - ih, ih + 0x04);
  blk.writeUInt32LE(4096 - ih, ih + 0x08);

  applyForwardUsa(blk, 0x28, 0x0012, 512);

  const parsed = parseIndxBlock(blk, 512, { carveSlack: true, expectedParentRec: 38 });
  assert.ok(parsed);
  assert.equal(parsed.fixupOk, true);
  assert.equal(parsed.entries.length, 1);
  assert.equal(parsed.entries[0].name, 'Common Files');
  assert.equal(parsed.entries[0].rec, 39);
  assert.equal(parsed.slackEntries.length, 1);
  assert.equal(parsed.slackEntries[0].name, 'SecretNote.md');
  assert.equal(parsed.slackEntries[0].rec, 501);
});

test('T6: Synthetic fragmented NTFS image end-to-end scan, extension merge, resident & deleted recovery', () => {
  // Build a 256 KB synthetic NTFS volume image (64 clusters * 4096B)
  const CS = 4096;
  const RS = 1024;
  const TOTAL_CLUSTERS = 64;
  const img = Buffer.alloc(TOTAL_CLUSTERS * CS);

  // 1. VBR at cluster 0
  img.write('NTFS    ', 0x03, 'latin1');
  img.writeUInt16LE(512, 0x0b); // bps
  img.writeUInt8(8, 0x0d);      // spc => 4096
  img.writeBigUInt64LE(BigInt(TOTAL_CLUSTERS * 8), 0x28);
  img.writeBigUInt64LE(2n, 0x30); // $MFT Run 0 starts at LCN 2 (clusters 2..6 => 20 records: 0..19)
  img.writeBigUInt64LE(2n, 0x38);
  img.writeInt8(-10, 0x40);       // 1024B MFT record
  img.writeInt8(1, 0x44);         // 4096B INDX block

  function writeAttrStd(buf, off, ftBig) {
    buf.writeUInt32LE(0x10, off + 0x00);
    buf.writeUInt32LE(0x48, off + 0x04);
    buf.writeUInt8(0, off + 0x08);
    buf.writeUInt32LE(0x30, off + 0x10);
    buf.writeUInt16LE(0x18, off + 0x14);
    const c = off + 0x18;
    buf.writeBigUInt64LE(ftBig, c + 0x00);
    buf.writeBigUInt64LE(ftBig, c + 0x08);
    buf.writeBigUInt64LE(ftBig, c + 0x10);
    buf.writeBigUInt64LE(ftBig, c + 0x18);
    return off + 0x48;
  }

  function writeAttrFn(buf, off, parentRec, parentSeq, ns, str) {
    const nb = Buffer.from(str, 'utf16le');
    const valLen = 0x42 + nb.length;
    const attrLen = Math.ceil((0x18 + valLen) / 8) * 8;
    buf.writeUInt32LE(0x30, off + 0x00);
    buf.writeUInt32LE(attrLen, off + 0x04);
    buf.writeUInt8(0, off + 0x08);
    buf.writeUInt32LE(valLen, off + 0x10);
    buf.writeUInt16LE(0x18, off + 0x14);
    const c = off + 0x18;
    buf.writeBigUInt64LE((BigInt(parentSeq) << 48n) | BigInt(parentRec), c + 0x00);
    nb.copy(buf, c + 0x42);
    buf.writeUInt8(str.length, c + 0x40);
    buf.writeUInt8(ns, c + 0x41);
    return off + attrLen;
  }

  function writeAttrDataResident(buf, off, payload) {
    const attrLen = Math.ceil((0x18 + payload.length) / 8) * 8;
    buf.writeUInt32LE(0x80, off + 0x00);
    buf.writeUInt32LE(attrLen, off + 0x04);
    buf.writeUInt8(0, off + 0x08);
    buf.writeUInt32LE(payload.length, off + 0x10);
    buf.writeUInt16LE(0x18, off + 0x14);
    payload.copy(buf, off + 0x18);
    return off + attrLen;
  }

  function writeAttrDataNonRes(buf, off, startVcn, lastVcn, allocSz, realSz, runBytes) {
    const attrLen = Math.ceil((0x40 + runBytes.length) / 8) * 8;
    buf.writeUInt32LE(0x80, off + 0x00);
    buf.writeUInt32LE(attrLen, off + 0x04);
    buf.writeUInt8(1, off + 0x08);
    buf.writeBigUInt64LE(BigInt(startVcn), off + 0x10);
    buf.writeBigUInt64LE(BigInt(lastVcn), off + 0x18);
    buf.writeUInt16LE(0x40, off + 0x20);
    buf.writeBigUInt64LE(BigInt(allocSz), off + 0x28);
    buf.writeBigUInt64LE(BigInt(realSz), off + 0x30);
    buf.writeBigUInt64LE(BigInt(realSz), off + 0x38);
    runBytes.copy(buf, off + 0x40);
    return off + attrLen;
  }

  function makeRecord(seq, flags, baseRec, baseSeq, buildFn) {
    const r = Buffer.alloc(RS);
    r.write('FILE', 0, 'latin1');
    r.writeUInt16LE(seq, 0x10);
    r.writeUInt16LE(0x38, 0x14);
    r.writeUInt16LE(flags, 0x16);
    if (baseRec > 0) {
      r.writeBigUInt64LE((BigInt(baseSeq) << 48n) | BigInt(baseRec), 0x20);
    }
    const endOff = buildFn(r, 0x38);
    r.writeUInt32LE(0xffffffff, endOff);
    r.writeUInt32LE(endOff + 8, 0x18);
    applyForwardUsa(r, 0x30, 0x0021, 512);
    return r;
  }

  // Fragmented $MFT:
  //  - Segment 0: LCN 2, count 5 clusters (records 0..19)
  //  - Segment 1: LCN 20, count 2 clusters (records 20..27)  => delta = +18 (0x12)
  const mftRunBytes = Buffer.from([0x11, 0x05, 0x02, 0x11, 0x02, 0x12, 0x00]);
  const rec0 = makeRecord(1, 0x01, 0, 0, (r, p) =>
    writeAttrDataNonRes(r, p, 0, 6, 7 * CS, 28 * RS, mftRunBytes)
  );
  rec0.copy(img, 2 * CS + 0 * RS);

  // Root rec 5
  const rec5 = makeRecord(5, 0x03, 0, 0, (r, p) => writeAttrFn(r, p, 5, 5, 3, '.'));
  rec5.copy(img, 2 * CS + 5 * RS);

  // $Bitmap rec 6: mark clusters 0..35 allocated, clusters 36..63 FREE (for deleted file recovery!)
  const bmPayload = Buffer.alloc(8, 0);
  for (let c = 0; c <= 35; c++) bmPayload[c >>> 3] |= 1 << (c & 7);
  const rec6 = makeRecord(6, 0x01, 0, 0, (r, p) => writeAttrDataResident(r, p, bmPayload));
  rec6.copy(img, 2 * CS + 6 * RS);

  const OLD_FT = 133450000000000000n; // ~2023 (Pre-format Grade A!)

  // Directory rec 16 ("Docs" under root 5)
  const rec16 = makeRecord(2, 0x03, 0, 0, (r, p) => {
    p = writeAttrStd(r, p, OLD_FT);
    p = writeAttrFn(r, p, 5, 5, 2, 'DOCS~1');
    p = writeAttrFn(r, p, 5, 5, 1, 'My Documents'); // Must pick ns=1 over ns=2!
    return p;
  });
  rec16.copy(img, 2 * CS + 16 * RS);

  // Resident small JSON file at rec 17 (in Segment 0)
  const jsonPayload = Buffer.from('{"engine":"v2","resident":true}', 'utf8');
  const rec17 = makeRecord(1, 0x01, 0, 0, (r, p) => {
    p = writeAttrStd(r, p, OLD_FT);
    p = writeAttrFn(r, p, 16, 2, 1, 'config.json');
    p = writeAttrDataResident(r, p, jsonPayload);
    return p;
  });
  rec17.copy(img, 2 * CS + 17 * RS);

  // Multi-extent fragmented file: Base Record at rec 21 (in Segment 1, LCN 20!) + Extension Record at rec 22!
  // Extent 0 at LCN 30 (1 cluster = 4096B of 'A'), Extent 1 at LCN 32 (1 cluster = 100B of 'B') => Total 4196B!
  img.fill(0x41, 30 * CS, 31 * CS);
  img.fill(0x42, 32 * CS, 32 * CS + 100);
  const rec21 = makeRecord(3, 0x01, 0, 0, (r, p) => {
    p = writeAttrStd(r, p, OLD_FT);
    p = writeAttrFn(r, p, 16, 2, 1, 'multi_extent.txt');
    p = writeAttrDataNonRes(r, p, 0, 0, 2 * CS, 4196, Buffer.from([0x11, 0x01, 0x1e, 0x00]));
    return p;
  });
  rec21.copy(img, 20 * CS + (21 - 20) * RS);

  const rec22 = makeRecord(1, 0x01, 21, 3, (r, p) =>
    writeAttrDataNonRes(r, p, 1, 1, 0, 0, Buffer.from([0x11, 0x01, 0x20, 0x00]))
  );
  rec22.copy(img, 20 * CS + (22 - 20) * RS);

  // Deleted file at rec 23 (`inUse=false` => flags=0x00) at FREE cluster 40 => recoverable Grade D!
  const delText = Buffer.from('recovered deleted content\n', 'utf8');
  delText.copy(img, 40 * CS);
  const rec23 = makeRecord(4, 0x00, 0, 0, (r, p) => {
    p = writeAttrStd(r, p, OLD_FT);
    p = writeAttrFn(r, p, 16, 2, 1, 'deleted_note.txt');
    p = writeAttrDataNonRes(r, p, 0, 0, CS, delText.length, Buffer.from([0x11, 0x01, 0x28, 0x00]));
    return p;
  });
  rec23.copy(img, 20 * CS + (23 - 20) * RS);

  // Deleted file at rec 24 (`inUse=false`) pointing to ALLOCATED cluster 30 => must be blocked by $Bitmap collision!
  const rec24 = makeRecord(5, 0x00, 0, 0, (r, p) => {
    p = writeAttrStd(r, p, OLD_FT);
    p = writeAttrFn(r, p, 16, 2, 1, 'collided_deleted.txt');
    p = writeAttrDataNonRes(r, p, 0, 0, CS, 100, Buffer.from([0x11, 0x01, 0x1e, 0x00]));
    return p;
  });
  rec24.copy(img, 20 * CS + (24 - 20) * RS);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ntfs-synth-'));
  const imgPath = path.join(tmpDir, 'synth.img');
  const outDir = path.join(tmpDir, 'out');
  fs.writeFileSync(imgPath, img);

  try {
    const reader = new RawVolumeReader(imgPath);
    try {
      reader.initNtfs();
      const { mapper, nodes, stats } = scanFullMft(reader, { keepResidentData: true });
      assert.equal(mapper.segments.length, 2);
      assert.equal(stats.extensionsMerged, 1);
      assert.equal(stats.multiExtentFiles, 1);

      const bitmap = new VolumeBitmap(bmPayload, TOTAL_CLUSTERS);
      const tree = buildDirectoryTree(nodes);

      assert.equal(tree.resolvePath(17).path, 'My Documents\\config.json');
      assert.equal(tree.resolvePath(21).path, 'My Documents\\multi_extent.txt');

      const rep = extractFiles(reader, nodes, tree, {
        outDir,
        bitmap,
        formatCutoffMs: Date.parse('2026-12-07T06:34:00Z'),
        includeDeleted: true,
      });

      assert.equal(rep.selfAudit.passed, true);
      assert.equal(rep.summary.extractedFiles, 3); // config.json + multi_extent.txt + deleted_note.txt (collided_deleted blocked!)
      assert.equal(rep.rejected.clusterCollisionDeleted, 1);

      const gotJson = fs.readFileSync(path.join(outDir, 'My Documents', 'config.json'), 'utf8');
      assert.equal(gotJson, '{"engine":"v2","resident":true}');

      const gotMulti = fs.readFileSync(path.join(outDir, 'My Documents', 'multi_extent.txt'));
      assert.equal(gotMulti.length, 4196);
      assert.equal(gotMulti[0], 0x41);
      assert.equal(gotMulti[4095], 0x41);
      assert.equal(gotMulti[4096], 0x42);
      assert.equal(gotMulti[4195], 0x42);

      const gotDel = fs.readFileSync(path.join(outDir, 'My Documents', 'deleted_note.txt'), 'utf8');
      assert.equal(gotDel, 'recovered deleted content\n');
    } finally {
      reader.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('T7: PNG structural validator verifies chunk CRC32 and trims trailing slack zeros', () => {
  function pngChunk(type, data) {
    const b = Buffer.alloc(12 + data.length);
    b.writeUInt32BE(data.length, 0);
    b.write(type, 4, 'latin1');
    data.copy(b, 8);
    b.writeUInt32BE(crc32(b, 4, 8 + data.length), 8 + data.length);
    return b;
  }
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = pngChunk('IHDR', Buffer.alloc(13, 1));
  const idat = pngChunk('IDAT', Buffer.from([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]));
  const iend = pngChunk('IEND', Buffer.alloc(0));
  const validPng = Buffer.concat([sig, ihdr, idat, iend]);
  const withSlackZeros = Buffer.concat([validPng, Buffer.alloc(128, 0)]);

  const res = validateFileBuffer(withSlackZeros, 'icon.png');
  assert.equal(res.ok, true);
  assert.equal(res.exactEnd, validPng.length);
});

test('T8: Win10/11 $Recycle.Bin $I v2 metadata decoder restores true pre-deletion filename and path', () => {
  const origPath = 'C:\\Users\\Alice\\Desktop\\quant_strategy_final.ipynb';
  const pathUtf16 = Buffer.from(origPath + '\0', 'utf16le');
  const ibuf = Buffer.alloc(0x1c + pathUtf16.length);
  ibuf.writeBigUInt64LE(2n, 0x00); // Version 2 (Win10/11)
  ibuf.writeBigUInt64LE(1061532n, 0x08); // Original size
  ibuf.writeBigUInt64LE(134095000000000000n, 0x10); // Deletion FILETIME
  ibuf.writeUInt32LE(origPath.length + 1, 0x18);
  pathUtf16.copy(ibuf, 0x1c);

  const meta = parseRecycleBinIBuffer(ibuf);
  assert.ok(meta);
  assert.equal(meta.version, 2);
  assert.equal(meta.originalSize, 1061532);
  assert.equal(meta.originalPath, origPath);
  assert.equal(meta.originalName, 'quant_strategy_final.ipynb');
});

test('T9: $UsnJrnl:$J USN_RECORD_V2 parser extracts FILE_DELETE events across 4KB pages', () => {
  const page = Buffer.alloc(4096, 0);
  const fname = Buffer.from('deleted_secret.json', 'utf16le');
  const recLen = Math.ceil((60 + fname.length) / 8) * 8;

  page.writeUInt32LE(recLen, 0x00);
  page.writeUInt16LE(2, 0x04); // MajorVersion = 2
  page.writeUInt16LE(0, 0x06);
  page.writeBigUInt64LE((3n << 48n) | 8888n, 0x08); // rec=8888, seq=3
  page.writeBigUInt64LE((1n << 48n) | 42n, 0x10);   // parentRec=42, parentSeq=1
  page.writeBigInt64LE(98765432n, 0x18);            // USN
  page.writeBigUInt64LE(134095000000000000n, 0x20); // Timestamp
  page.writeUInt32LE(USN_REASON_FILE_DELETE, 0x28);
  page.writeUInt32LE(0x20, 0x34);                   // FileAttributes = ARCHIVE
  page.writeUInt16LE(fname.length, 0x38);
  page.writeUInt16LE(60, 0x3a);
  fname.copy(page, 60);

  const events = parseUsnBuffer(page);
  assert.equal(events.length, 1);
  assert.equal(events[0].rec, 8888);
  assert.equal(events[0].parentRec, 42);
  assert.equal(events[0].name, 'deleted_secret.json');
  assert.deepEqual(events[0].reasons, ['DELETE']);
});

test('T10: $Bitmap-guided unallocated space carver recovers intact PNG while skipping allocated clusters', () => {
  const CS = 4096;
  const TOTAL_CLUSTERS = 16;
  const img = Buffer.alloc(TOTAL_CLUSTERS * CS, 0);

  // VBR at cluster 0 + minimal FILE sig at cluster 1
  img.write('NTFS    ', 0x03, 'latin1');
  img.writeUInt16LE(512, 0x0b);
  img.writeUInt8(8, 0x0d);
  img.writeBigUInt64LE(BigInt(TOTAL_CLUSTERS * 8), 0x28);
  img.writeBigUInt64LE(1n, 0x30);
  img.writeBigUInt64LE(1n, 0x38);
  img.writeInt8(-10, 0x40);
  img.writeInt8(1, 0x44);
  img.write('FILE', 1 * CS, 'latin1');

  function pngChunk(type, data) {
    const b = Buffer.alloc(12 + data.length);
    b.writeUInt32BE(data.length, 0);
    b.write(type, 4, 'latin1');
    data.copy(b, 8);
    b.writeUInt32BE(crc32(b, 4, 8 + data.length), 8 + data.length);
    return b;
  }
  const validPng = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', Buffer.alloc(13, 1)),
    pngChunk('IDAT', Buffer.from([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01])),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);

  // Put one PNG in ALLOCATED cluster 2 (must be skipped!) and one PNG in FREE cluster 6 (must be carved!)
  validPng.copy(img, 2 * CS);
  validPng.copy(img, 6 * CS);

  // Bitmap: clusters 0..3 allocated (0x0F), clusters 4..15 free (0x00)
  const bm = new VolumeBitmap(Buffer.from([0x0f, 0x00]), TOTAL_CLUSTERS);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ntfs-carve-'));
  const imgPath = path.join(tmpDir, 'carve.img');
  const carveOut = path.join(tmpDir, 'carved_out');
  fs.writeFileSync(imgPath, img);

  try {
    const reader = new RawVolumeReader(imgPath);
    try {
      reader.initNtfs();
      const res = carveUnallocatedSpace(reader, bm, {
        outDir: carveOut,
        startLcn: 0,
        maxScanMB: 1,
      });
      assert.equal(res.carvedCount, 1);
      assert.equal(res.files[0].lcn, 6);
      assert.equal(res.files[0].ext, 'png');
      assert.equal(res.files[0].size, validPng.length);
    } finally {
      reader.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
