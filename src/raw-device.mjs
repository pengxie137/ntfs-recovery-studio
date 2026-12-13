// D:\recovery\engine\src\raw-device.mjs
// Read-only raw volume / disk image access, 512B sector-aligned I/O, VBR parser, volume enumerator, and source-volume write fence.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export const DEFAULT_SECTOR_SIZE = 512;

/**
 * Normalize volume identifier (e.g. "C", "C:", "\\\\.\\C:", or path to a .img file).
 */
export function normalizeVolumePath(vol) {
  const s = String(vol || '').trim();
  if (/^[A-Za-z]:?$/.test(s)) {
    return `\\\\.\\${s[0].toUpperCase()}:`;
  }
  if (/^\\\\\.\\[A-Za-z]:\\?$/.test(s)) {
    return `\\\\.\\${s[4].toUpperCase()}:`;
  }
  return s;
}

/**
 * Extract drive letter (uppercase, e.g. "C") for ANY Windows path or raw device.
 */
export function extractDriveLetter(p) {
  const s = String(p || '').trim();
  const mRaw = /^\\\\\.\\([A-Za-z]):/.exec(s);
  if (mRaw) return mRaw[1].toUpperCase();
  const mDirect = /^([A-Za-z]):/.exec(s);
  if (mDirect) return mDirect[1].toUpperCase();
  const resolved = path.resolve(s);
  const mPath = /^([A-Za-z]):/.exec(resolved);
  return mPath ? mPath[1].toUpperCase() : null;
}

/**
 * Extract drive letter ONLY if `sourceVolume` designates a live volume device (e.g. "\\\\.\\C:", "C:", "C:\\"),
 * returning `null` when `sourceVolume` is an offline `.img`/`.raw` disk image file.
 */
export function extractLiveVolumeLetter(sourceVolume) {
  const s = String(sourceVolume || '').trim();
  const mRaw = /^\\\\\.\\([A-Za-z]):\\?$/.exec(s);
  if (mRaw) return mRaw[1].toUpperCase();
  const mRoot = /^([A-Za-z]):\\?$/.exec(s);
  if (mRoot) return mRoot[1].toUpperCase();
  return null;
}

/**
 * Enforce Spec §12: NEVER allow writing output files onto the live source volume being recovered,
 * and verify sufficient free space on the destination volume before extraction starts.
 */
export function assertSafeOutputTarget(sourceVolume, outDir, requiredBytes = 0) {
  const srcDrive = extractLiveVolumeLetter(sourceVolume);
  const resolvedOut = path.resolve(outDir);
  const dstDrive = extractDriveLetter(outDir) || extractDriveLetter(resolvedOut);

  if (srcDrive && dstDrive && srcDrive === dstDrive) {
    throw new Error(
      `[SAFETY_FENCE] Refusing to write recovery output (${resolvedOut}) onto source volume (${sourceVolume}). Output MUST reside on a different physical/logical volume.`
    );
  }

  fs.mkdirSync(resolvedOut, { recursive: true });
  if (requiredBytes > 0 && typeof fs.statfsSync === 'function') {
    const st = fs.statfsSync(resolvedOut);
    const freeBytes = Number(st.bavail) * Number(st.bsize);
    if (Number.isFinite(freeBytes) && freeBytes < requiredBytes) {
      throw new Error(
        `[DISK_SPACE_FENCE] Destination ${resolvedOut} has ${(freeBytes / 1048576).toFixed(1)} MB free, below required ${(requiredBytes / 1048576).toFixed(1)} MB.`
      );
    }
  }
  return resolvedOut;
}

/**
 * Parse NTFS Volume Boot Record (VBR, first 512 bytes of partition).
 */
export function parseVbr(vbrBuf) {
  if (!Buffer.isBuffer(vbrBuf) || vbrBuf.length < 512) {
    throw new Error('VBR buffer must be at least 512 bytes');
  }
  const oemId = vbrBuf.subarray(0x03, 0x0b).toString('latin1');
  if (oemId !== 'NTFS    ') {
    throw new Error(`Invalid NTFS OEM ID: ${JSON.stringify(oemId)} (expected "NTFS    ")`);
  }

  const bytesPerSector = vbrBuf.readUInt16LE(0x0b);
  const sectorsPerClusterRaw = vbrBuf.readUInt8(0x0d);
  // NTFS 3.1+ supports large clusters encoded as negative power-of-two (244..255 => 2^(256-val))
  const sectorsPerCluster =
    sectorsPerClusterRaw > 128
      ? 1 << (256 - sectorsPerClusterRaw)
      : sectorsPerClusterRaw;

  if (bytesPerSector < 512 || (bytesPerSector & (bytesPerSector - 1)) !== 0) {
    throw new Error(`Invalid BytesPerSector: ${bytesPerSector}`);
  }
  const clusterSize = bytesPerSector * sectorsPerCluster;
  const totalSectors = Number(vbrBuf.readBigUInt64LE(0x28));
  const totalBytes = totalSectors * bytesPerSector;
  const totalClusters = Math.floor(totalBytes / clusterSize);

  const mftLcn = Number(vbrBuf.readBigUInt64LE(0x30));
  const mftMirrLcn = Number(vbrBuf.readBigUInt64LE(0x38));

  const rawRec = vbrBuf.readInt8(0x40);
  const recordSize = rawRec < 0 ? 1 << -rawRec : rawRec * clusterSize;

  const rawIdx = vbrBuf.readInt8(0x44);
  const indexBlockSize = rawIdx < 0 ? 1 << -rawIdx : rawIdx * clusterSize;

  const volumeSerialHex = vbrBuf.readBigUInt64LE(0x48).toString(16).padStart(16, '0');

  return {
    oemId: oemId.trim(),
    bytesPerSector,
    sectorsPerCluster,
    clusterSize,
    totalSectors,
    totalBytes,
    totalClusters,
    mftLcn,
    mftOffset: mftLcn * clusterSize,
    mftMirrLcn,
    mftMirrOffset: mftMirrLcn * clusterSize,
    recordSize,
    indexBlockSize,
    volumeSerialHex,
  };
}

/**
 * Sector-aligned strictly read-only RawVolumeReader.
 * All underlying fs.readSync calls guarantee:
 *   1. offset % sectorSize === 0
 *   2. length % sectorSize === 0
 * Eliminates Windows Raw Device EINVAL (-4071) completely while reusing buffers.
 */
export class RawVolumeReader {
  constructor(volumeOrImagePath) {
    this.target = normalizeVolumePath(volumeOrImagePath);
    try {
      // Strictly read-only ('r') — NEVER open raw volumes with write flags
      this.fd = fs.openSync(this.target, 'r');
    } catch (err) {
      if (err && (err.code === 'EACCES' || err.code === 'EPERM')) {
        throw new Error(
          `Cannot open ${this.target} (${err.code}): Administrator privileges are required for raw volume access.`
        );
      }
      throw err;
    }

    this.sectorSize = DEFAULT_SECTOR_SIZE;
    this.vbr = null;
    this._smallScratch = Buffer.allocUnsafe(64 * 1024); // Reusable 64KB aligned scratch
    this.ioStats = { syscalls: 0, bytesRead: 0 };
  }

  /**
   * Read VBR and validate primary $MFT (or fallback $MFTMirr) "FILE" signature.
   */
  initNtfs() {
    const vbrBuf = Buffer.alloc(4096);
    const n = fs.readSync(this.fd, vbrBuf, 0, 4096, 0);
    this.ioStats.syscalls++;
    this.ioStats.bytesRead += n;
    if (n < 512) throw new Error(`Short VBR read on ${this.target}: got ${n} bytes`);

    const geom = parseVbr(vbrBuf);
    this.sectorSize = geom.bytesPerSector;

    // Verify "FILE" magic at mftOffset; fallback to $MFTMirr if record 0 header is damaged
    const rec0 = this.readAlignedCopy(geom.mftOffset, geom.recordSize);
    let usingMirror = false;
    if (rec0.subarray(0, 4).toString('latin1') !== 'FILE') {
      const mirr0 = this.readAlignedCopy(geom.mftMirrOffset, geom.recordSize);
      if (mirr0.subarray(0, 4).toString('latin1') !== 'FILE') {
        throw new Error(
          `Neither $MFT (offset ${geom.mftOffset}) nor $MFTMirr (offset ${geom.mftMirrOffset}) starts with "FILE"`
        );
      }
      usingMirror = true;
    }

    this.vbr = { ...geom, usingMirror };
    return this.vbr;
  }

  /**
   * Read an already sector-aligned region directly into caller-provided `targetBuf` at `targetOffset`.
   */
  readAlignedInto(targetBuf, targetOffset, alignedLength, alignedDiskOffset) {
    const s = this.sectorSize;
    if (alignedDiskOffset < 0 || !Number.isSafeInteger(alignedDiskOffset)) {
      throw new Error(`Invalid disk offset: ${alignedDiskOffset}`);
    }
    if (alignedDiskOffset % s !== 0 || alignedLength % s !== 0) {
      throw new Error(
        `Unaligned raw read Into(len=${alignedLength}, off=${alignedDiskOffset}, sector=${s})`
      );
    }
    const n = fs.readSync(this.fd, targetBuf, targetOffset, alignedLength, alignedDiskOffset);
    this.ioStats.syscalls++;
    this.ioStats.bytesRead += n;
    return n;
  }

  /**
   * Read arbitrary (possibly unaligned) byte range [offset, offset + length) and return a fresh Buffer copy.
   */
  readAlignedCopy(offset, length) {
    if (length <= 0) return Buffer.alloc(0);
    const s = this.sectorSize;
    const alignedStart = Math.floor(offset / s) * s;
    const headPad = offset - alignedStart;
    const alignedLen = Math.ceil((headPad + length) / s) * s;

    const scratch =
      alignedLen <= this._smallScratch.length
        ? this._smallScratch
        : Buffer.allocUnsafe(alignedLen);

    const n = this.readAlignedInto(scratch, 0, alignedLen, alignedStart);
    const avail = Math.max(0, Math.min(length, n - headPad));
    const out = Buffer.allocUnsafe(avail);
    scratch.copy(out, 0, headPad, headPad + avail);
    return out;
  }

  close() {
    if (this.fd !== null) {
      try {
        fs.closeSync(this.fd);
      } finally {
        this.fd = null;
      }
    }
  }
}

/**
 * Enumerate logical drives on Windows with total/free bytes, filesystem type, and raw-read capability.
 */
export function listSystemVolumes() {
  const drives = [];
  let psVolumes = null;

  try {
    const rawJson = execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Get-Volume | Where-Object { $_.DriveLetter } | Select-Object DriveLetter, FileSystemLabel, FileSystem, DriveType, Size, SizeRemaining | ConvertTo-Json -Compress',
      ],
      { encoding: 'utf8', timeout: 4000, windowsHide: true }
    ).trim();
    if (rawJson) {
      const parsed = JSON.parse(rawJson);
      psVolumes = Array.isArray(parsed) ? parsed : [parsed];
    }
  } catch {
    psVolumes = null;
  }

  const letters = psVolumes
    ? psVolumes.map((v) => String(v.DriveLetter).toUpperCase())
    : 'CDEFGHIJKLMNOPQRSTUVWXYZ'.split('').filter((L) => fs.existsSync(`${L}:\\`));

  for (const letter of letters) {
    const meta = psVolumes?.find((v) => String(v.DriveLetter).toUpperCase() === letter) || null;
    const rootPath = `${letter}:\\`;
    const devicePath = `\\\\.\\${letter}:`;
    let totalBytes = Number(meta?.Size || 0);
    let freeBytes = Number(meta?.SizeRemaining || 0);

    if ((!totalBytes || !freeBytes) && typeof fs.statfsSync === 'function') {
      try {
        const st = fs.statfsSync(rootPath);
        totalBytes = Number(st.blocks) * Number(st.bsize);
        freeBytes = Number(st.bavail) * Number(st.bsize);
      } catch {}
    }

    let rawReadable = false;
    let ntfsVbr = null;
    let rawError = null;
    try {
      const r = new RawVolumeReader(devicePath);
      try {
        ntfsVbr = r.initNtfs();
        rawReadable = true;
      } finally {
        r.close();
      }
    } catch (err) {
      rawError = err.message;
    }

    drives.push({
      letter,
      rootPath,
      devicePath,
      label: meta?.FileSystemLabel || '',
      fileSystem: ntfsVbr ? 'NTFS' : meta?.FileSystem || 'UNKNOWN',
      driveType: meta?.DriveType || 'Fixed',
      totalBytes,
      freeBytes,
      totalGB: +(totalBytes / 1073741824).toFixed(2),
      freeGB: +(freeBytes / 1073741824).toFixed(2),
      rawReadable,
      rawError,
      vbr: ntfsVbr,
    });
  }

  return drives;
}
