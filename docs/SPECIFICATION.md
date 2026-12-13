# NTFS 数据恢复引擎 · 逆向分析与技术实现规格 (v3.0)

> 版本：v3.0 · 零依赖 Node.js ESM (`>= 18`) + Windows 原生无黑框管理员桌面工作台
> 核心设计准则：**全程只读取证、跨扇区 USA 精确还原、多段二分寻址、序列号防错挂、`$Bitmap` 簇冲突阻断、结构闭合自证**

---

## 1. 原始卷只读访问与安全栅栏

### 1.1 512 字节扇区对齐读取
Windows 原始卷设备（如 `\\.\C:`）要求底层 `fs.readSync(fd, buf, bufOff, len, diskOff)` 的 **`len` 与 `diskOff` 同时是 `BytesPerSector`（通常 512）的整数倍**，否则直接报 `EINVAL (-4071)`：

```js
const alignedStart = Math.floor(offset / sectorSize) * sectorSize;
const headPad      = offset - alignedStart;
const alignedLen   = Math.ceil((headPad + length) / sectorSize) * sectorSize;
fs.readSync(fd, scratch, 0, alignedLen, alignedStart);
const out = Buffer.from(scratch.subarray(headPad, headPad + length));
```

### 1.2 三重安全栅栏
1. **写源盘硬阻断（`[SAFETY_FENCE]`）**：解析实时源卷盘符与目标输出目录盘符；只要落于同一逻辑卷立即中止，绝不向被恢复源盘写任何字节（离线 `.img`/`.raw` 镜像文件除外）。
2. **剩余空间预检（`[DISK_SPACE_FENCE]`）**：调用 `fs.statfsSync` 核验目标卷可用字节数。
3. **原子落盘**：所有提取文件先写 `.ntfspart` 临时后缀并做格式结构闭合校验，通过后再 `fs.renameSync` 原子转正；本地 HTTP 工作台仅绑定 `127.0.0.1` 并强制校验 `Host`、`Origin` 与 `Sec-Fetch-Site` 防御跨站调用与 DNS 重绑定。

---

## 2. VBR 与 `$MFTMirr` 双重引导偏移表

| 偏移 | 长度 | 类型 | 字段 | 说明 |
|---|---|---|---|---|
| `0x03` | 8 | ASCII | `OEM ID` | `"NTFS    "`（含 4 空格） |
| `0x0B` | 2 | `uint16LE` | `BytesPerSector` | 每扇区字节数（通常 512） |
| `0x0D` | 1 | `uint8` | `SectorsPerCluster` | `<=128` 直接取扇区数；`>128` 为 `1 << (256 - val)` |
| `0x28` | 8 | `uint64LE` | `TotalSectors` | 卷总扇区数 |
| `0x30` | 8 | `uint64LE` | `MFT LCN` | 主 `$MFT` 起始逻辑簇号 |
| `0x38` | 8 | `uint64LE` | `MFTMirr LCN` | `$MFTMirr` 备份起始簇号（主记录 0 损坏时自动回退） |
| `0x40` | 1 | `int8` | `ClustersPerMFTRecord` | `<0` 时为 `1 << (-val)`（`-10` → 1024B）；`>0` 时为 `val * clusterSize` |
| `0x44` | 1 | `int8` | `ClustersPerIndexBlock` | `<0` 时为 `1 << (-val)`；`>0` 时为 `val * clusterSize`（常见 4096B） |

---

## 3. MFT 记录结构、USA 跨扇区还原与分段映射

### 3.1 `FILE` 记录头与 USA（Update Sequence Array）跨扇区还原
NTFS 在写入 1024B `FILE` 记录（2 扇区）或 4096B `INDX` 块（8 扇区）前，会将**每个 512B 扇区的末尾 2 字节**（`0x1FE..0x1FF`、`0x3FE..0x3FF`...）替换为更新序列号 `USN`（位于 `UpdateSequenceOffset @ 0x04`），并将原始字节依次保存在 USA 数组中。

若解析属性前未执行 `applyUsaFixup`：
- 当非常驻 `$DATA` 属性恰好始于 `0x1C8` 或 `0x1CC` 时，其 `RealSize`（`+0x30`，8 字节）会跨越 `0x1FE..0x1FF`，导致高 16 位或 bit 16..31 被 `USN` 污染，产生 `1.4 PB ~ 6.2 PB` 或 `+0x10000` 阶跃的“伪损坏”；同理跨 `0x1FE` 的 Runlist 与 UTF-16LE 文件名也会发生 2 字节错乱。
- 在属性遍历前统一执行 `applyUsaFixup` 后，70 万级 MFT 记录的 `RealSize > AllocSize` 伪损坏率从千分之二直接归零（`0`），同时可精确检出真正的物理撕裂写扇区（`tornSectors > 0`）。

### 3.2 多段 `$MFT` 二分物理寻址（`MftMapper`）与两遍扩展记录拼接
- `$MFT` 随系统增长会分裂为多段不连续 Run，绝不可用线性公式 `mftOffset + recNo * recordSize` 寻址；必须将 `$MFT` Runlist 构建为累加记录区间表 `[{ startRec, endRec, diskBase }]` 做 $O(\log K)$ 二分映射。
- **两遍合并**：第一遍以 4 MB 对齐分块顺序扫描，第二遍校验序列号（`ext.baseSeq === base.seq` 或已删配对 `base.seq - 1 === ext.baseSeq`）合并 `BaseRecord != 0` 的扩展记录；多段非常驻 `$DATA` 按 `StartingVCN`（`+0x10`）升序拼接，若段间存在未映射 VCN 空洞则自动插入稀疏虚拟簇以保证偏移零错位。

---

## 4. 属性矩阵、Runlist 稀疏/压缩解码与 `$Recycle.Bin` 配对

1. **`$STANDARD_INFORMATION` (`0x10`) 与 `$FILE_NAME` (`0x30`)**：
   - 时间戳顺序统一为：`+0x00 Creation (ctime)`、`+0x08 FileAltered (mtime)`、`+0x10 MFTChanged`、`+0x18 LastRead (atime)`。
   - 多命名空间优先级严格固定为：`1 (Win32 长名) > 3 (Win32&DOS) > 0 (POSIX) > 2 (DOS 8.3 短名)`。
2. **`$DATA` (`0x80`) 全形态提取**：
   - **常驻内联 (`NonResident === 0`)**：直接从 MFT 记录内存切片提取，不占外部数据簇，完全免疫数据区 SSD TRIM。
   - **非常驻 (`NonResident === 1`)**：以 2 MB 连续簇批读流式写出；当 `0 <= InitializedSize (+0x38) < RealSize (+0x30)` 时，对 `[InitializedSize, RealSize)` 区间直接写零，防止混入未初始化磁盘残留。
   - **稀疏段 (`offSize === 0`)**：生成 `{ lcn: null, count, sparse: true }` 写零，严禁复用前一段 `currentLcn`；当 `lenSize, offSize <= 6` 时采用原生 `Buffer.readUIntLE / readIntLE` 实现零 `BigInt` 分配高速解码。
   - **透明压缩 (`AttributeFlags & 0x0001`)**：按 16 簇（64 KB）压缩单元执行原生 **LZNT1** 动态位宽滑动窗口解压。
3. **`$Recycle.Bin`（`$I*` → `$R*`）原路径配对**：
   - 自动解析同 SID 目录下的 `$Ixxxxxx` 元数据（Win10/11 v2：`0x08` 原始大小、`0x10` 删除时刻、`0x18` 字符长度、`0x1C` UTF-16LE 原始绝对路径），将 `$Rxxxxxx` 载荷自动还原回删除前的真实文件名与目录层级。

---

## 5. 双引擎目录树、`$I30` 残余空间、`$UsnJrnl:$J` 与空闲簇雕刻

1. **父序列号防错挂正向建树**：向上回溯至根记录 `rec === 5` 时逐跳核对 `ParentSequenceNumber`；若父槽位已被新系统复用导致序列号失配，立即隔离标记为 `ORPHAN_SEQ_MISMATCH`，杜绝旧文件错挂进新系统无关目录。
2. **`INDX` (`+0x18`) 与 `INDEX_ENTRY` (`uint8@+0x50` / `uint8@+0x51`) 精确解析**：
   - `INDX` 4096B 块在 USA Fixup 后从 **`+0x18`** 读取 `INDEX_HEADER`。
   - `INDEX_ENTRY` 从 `+0x10` 起内嵌子项 `$FILE_NAME` 副本：**`+0x50` 为 `1 字节 uint8 NameLength`，`+0x51` 为 `1 字节 uint8 Namespace`**，`+0x52` 为 UTF-16LE 文件名。
   - 同时按 8 字节对齐扫描 `[0x18 + IndexLength, 0x18 + AllocatedLength)` 尾部残余区（Slack Space），找回已从活跃 B-Tree 移出的历史目录项。
3. **`$Extend\$UsnJrnl:$J` 变更时间线**：利用稀疏 Runlist 直接跳至末尾物理簇，按 4 KB 页对齐解析 `USN_RECORD_V2` 的 `FILE_DELETE` 与 `RENAME` 记录，并与现存 MFT 序列号交叉判定 `DELETED_INTACT` 可救状态。
4. **`$Bitmap`（记录 6）冲突守卫与裸签名雕刻**：
   - 对 `inUse === false` 的已删除记录校验其物理簇在 `$Bitmap` 中是否仍为空闲，阻断簇已被新文件占用的假恢复。
   - 对 MFT 记录已被覆盖的场景，按 `$Bitmap` 仅扫描未分配空闲簇，基于头尾结构闭合（PNG 全块 CRC32 + `IEND`、JPEG `FF D9`、PDF `%%EOF`、ZIP/Office `EOCD` + 中央目录、SQLite3 `pageSize * pageCount`）直接雕刻连续文件。
