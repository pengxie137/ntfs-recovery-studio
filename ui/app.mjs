// D:\recovery\engine\ui\app.mjs
// Frontend Controller for NTFS Data Recovery Studio v3.0

const state = {
  volumes: [],
  loaded: false,
  sourceVolume: '\\\\.\\C:',
  activeMode: 'explorer', // 'explorer' | 'usn' | 'carve'
  virtualFolder: 'ALL',   // 'ALL' | 'RECYCLE' | 'DELETED' | 'RESIDENT' | 'ORPHAN' | null
  selectedDirRec: null,
  selectedDirPath: '',
  page: 1,
  pageSize: 100,
  currentItems: [],
  totalMatched: 0,
  totalMatchedBytes: 0,
  checkedRecs: new Set(),
  activePreviewRec: null,
  usnEvents: [],
  busy: false,
};

const $ = (id) => document.getElementById(id);

function fmtBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes === 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1073741824) return `${(bytes / 1048576).toFixed(2)} MB`;
  return `${(bytes / 1073741824).toFixed(2)} GB`;
}

function fmtLocalTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function apiGet(url) {
  const r = await fetch(url);
  const j = await r.json();
  if (!j.ok) throw new Error(j.error || 'Request failed');
  return j;
}

async function apiPost(url, body = {}) {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const j = await r.json();
  if (!j.ok) throw new Error(j.error || 'Request failed');
  return j;
}

function setBusy(flag) {
  state.busy = flag;
  $('scanBtn').disabled = flag;
  $('cancelBtn').classList.toggle('hidden', !flag);
  if (!flag) {
    setTimeout(() => {
      if (!state.busy) $('progressBarWrap').classList.add('hidden');
    }, 1200);
  } else {
    $('progressBarWrap').classList.remove('hidden');
  }
  updateDockState();
}

// Connect SSE live progress
function initSse() {
  const es = new EventSource('/api/events');
  es.addEventListener('progress', (ev) => {
    try {
      const d = JSON.parse(ev.data);
      $('progressBarWrap').classList.remove('hidden');
      $('progressPhaseBadge').textContent = String(d.phase || 'TASK').toUpperCase();
      $('progressText').textContent = d.message || '';
      const pct = Math.max(0, Math.min(100, Number(d.percent ?? 0)));
      $('progressPct').textContent = `${pct}%`;
      $('progressFill').style.width = `${pct}%`;
    } catch {}
  });
}

// Check source drive != output drive safety fence live in UI
function checkSafetyFenceUi() {
  const srcMatch = /([A-Za-z]):/.exec($('volumeSelect').value || '');
  const dstMatch = /^([A-Za-z]):/.exec(($('outDirInput').value || '').trim());
  const srcDrive = srcMatch ? srcMatch[1].toUpperCase() : null;
  const dstDrive = dstMatch ? dstMatch[1].toUpperCase() : null;
  const badge = $('safetyFenceBadge');

  if (srcDrive && dstDrive && srcDrive === dstDrive) {
    badge.className = 'fence-badge fence-bad';
    badge.textContent = `⛔ 禁止写源盘 (${srcDrive}: = ${dstDrive}:) 请改用其它盘`;
    return false;
  }
  badge.className = 'fence-badge fence-ok';
  badge.textContent = `🛡 源盘 ${srcDrive || '?'}: ≠ 目标盘 ${dstDrive || '?'}: · 安全栅栏通过`;
  return true;
}

function updateDockState() {
  const safe = checkSafetyFenceUi();
  const selN = state.checkedRecs.size;
  $('selectedCountBadge').textContent = selN.toLocaleString();
  $('dockSelCount').textContent = selN.toLocaleString();
  $('extractSelectedBtn').disabled = state.busy || !state.loaded || !safe || selN === 0;
  $('extractFilteredBtn').disabled = state.busy || !state.loaded || !safe || state.totalMatched === 0;
}

// Load Volumes
async function loadVolumes() {
  const sel = $('volumeSelect');
  sel.innerHTML = '<option>正在探测磁盘卷...</option>';
  try {
    const { volumes } = await apiGet('/api/volumes');
    state.volumes = volumes;
    sel.innerHTML = '';
    for (const v of volumes) {
      const opt = document.createElement('option');
      opt.value = v.devicePath;
      const status = v.rawReadable ? '只读就绪' : '需管理员权限';
      opt.textContent = `${v.letter}: ${v.label ? `[${v.label}] ` : ''}${v.fileSystem} · ${v.totalGB} GB (剩 ${v.freeGB} GB) · ${status}`;
      sel.appendChild(opt);
    }
    // Auto-pick a safe non-source drive for output directory if available
    autoAdjustSafeOutDir();
  } catch (err) {
    sel.innerHTML = `<option value="\\\\.\\C:">\\\\.\\C: (默认系统卷)</option>`;
  }
  checkSafetyFenceUi();
}

function autoAdjustSafeOutDir() {
  const srcMatch = /([A-Za-z]):/.exec($('volumeSelect').value || '');
  const srcLetter = srcMatch ? srcMatch[1].toUpperCase() : 'C';
  const curOut = ($('outDirInput').value || '').trim();
  if (!curOut || curOut.toUpperCase().startsWith(`${srcLetter}:`)) {
    const alt = state.volumes.find((v) => v.letter !== srcLetter && v.freeGB > 0.5);
    if (alt) {
      $('outDirInput').value = `${alt.letter}:\\NTFS_Recovered`;
    }
  }
  updateDockState();
}

function getFormatTimeIso() {
  const raw = $('formatTimeInput').value;
  if (!raw) return null;
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

// Update KPI dashboard after scan or regrade
function renderSessionSummary(summary) {
  state.loaded = true;
  state.sourceVolume = summary.volume;
  $('regradeBtn').disabled = false;

  // Auto-populate detected OS install anchor if user left formatTimeInput empty
  if (!$('formatTimeInput').value && summary.suggestedFormatTime) {
    const d = new Date(summary.suggestedFormatTime);
    if (!Number.isNaN(d.getTime())) {
      const pad = (n) => String(n).padStart(2, '0');
      $('formatTimeInput').value = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    }
  }

  $('kpiGradeA').textContent = (summary.grades.A || 0).toLocaleString();
  $('kpiGradeASub').textContent = summary.formatTime
    ? `早于 ${fmtLocalTime(summary.formatTime)}`
    : '当前未设时间分界（全部存活）';

  $('kpiDeleted').textContent = (summary.grades.D || 0).toLocaleString();
  $('kpiDeletedSub').textContent = `C级新系统文件已隔离 ${(summary.grades.C || 0).toLocaleString()} 个`;

  $('kpiRecycle').textContent = (summary.specialCounts.recycleBin || 0).toLocaleString();
  $('kpiResident').textContent = (summary.specialCounts.resident || 0).toLocaleString();

  const st = summary.scanStats;
  $('kpiHealth').textContent = `${st.mftSegments} 段 · ${(st.scannedSlots / 10000).toFixed(1)}万槽`;
  const freePct = summary.bitmapSummary
    ? ((1 - summary.bitmapSummary.usedRatio) * 100).toFixed(1)
    : '?';
  $('kpiHealthSub').textContent = `Fixup 撕裂 ${st.fixupTornRecords} · 空闲簇 ${freePct}% · ${(st.elapsedMs / 1000).toFixed(2)}s`;

  $('svAllCount').textContent = summary.totalIndexedFiles.toLocaleString();
  $('svRecycleCount').textContent = summary.specialCounts.recycleBin.toLocaleString();
  $('svDeletedCount').textContent = summary.specialCounts.deleted.toLocaleString();
  $('svResidentCount').textContent = summary.specialCounts.resident.toLocaleString();
  $('svOrphanCount').textContent = summary.specialCounts.orphanMismatch.toLocaleString();
}

// Lazy Directory Tree Builder
async function loadRootTree() {
  const container = $('dirTreeContainer');
  container.innerHTML = '<div class="empty-hint">正在加载根目录...</div>';
  const { items } = await apiGet('/api/tree?parentRec=5');
  container.innerHTML = '';
  for (const item of items) {
    container.appendChild(createDirNodeEl(item));
  }
}

function createDirNodeEl(item) {
  const wrap = document.createElement('div');

  const row = document.createElement('div');
  row.className = 'dir-row';
  row.dataset.rec = item.rec;

  const left = document.createElement('div');
  left.className = 'dir-left';

  const caret = document.createElement('span');
  caret.className = 'dir-caret';
  caret.textContent = item.hasSubDirs ? '▶' : '·';

  const nameSpan = document.createElement('span');
  nameSpan.className = 'dir-name';
  nameSpan.textContent = `📁 ${item.name}`;
  if (!item.inUse) nameSpan.textContent = `🗑️ ${item.name}`;

  left.appendChild(caret);
  left.appendChild(nameSpan);
  row.appendChild(left);

  if (item.subtreeGradeA > 0) {
    const badgeA = document.createElement('span');
    badgeA.className = 'pill pill-green';
    badgeA.title = `子目录含 ${item.subtreeGradeA} 个 A 级旧文件 / 共 ${item.subtreeFiles} 个文件`;
    badgeA.textContent = item.subtreeGradeA.toLocaleString();
    row.appendChild(badgeA);
  } else if (item.subtreeFiles > 0) {
    const badgeAll = document.createElement('span');
    badgeAll.className = 'pill';
    badgeAll.textContent = item.subtreeFiles.toLocaleString();
    row.appendChild(badgeAll);
  }

  const childrenBox = document.createElement('div');
  childrenBox.className = 'dir-children hidden';
  let loadedChildren = false;
  let expanded = false;

  const toggleExpand = async (e) => {
    if (e) e.stopPropagation();
    if (!item.hasSubDirs) return;
    expanded = !expanded;
    caret.textContent = expanded ? '▼' : '▶';
    childrenBox.classList.toggle('hidden', !expanded);
    if (expanded && !loadedChildren) {
      loadedChildren = true;
      childrenBox.innerHTML = '<div class="muted" style="padding:4px 8px">加载中...</div>';
      const { items } = await apiGet(`/api/tree?parentRec=${item.rec}`);
      childrenBox.innerHTML = '';
      for (const sub of items) childrenBox.appendChild(createDirNodeEl(sub));
    }
  };

  caret.addEventListener('click', toggleExpand);

  row.addEventListener('click', () => {
    document.querySelectorAll('.tree-item.active, .dir-row.active').forEach((el) => el.classList.remove('active'));
    row.classList.add('active');
    state.virtualFolder = null;
    state.selectedDirRec = item.rec;
    state.selectedDirPath = item.path;
    $('currentScopeLabel').textContent = `📁 ${item.path}`;
    state.page = 1;
    refreshFileTable();
    if (item.hasSubDirs && !expanded) toggleExpand();
  });

  wrap.appendChild(row);
  wrap.appendChild(childrenBox);
  return wrap;
}

function getActiveGradesFilter() {
  return [...document.querySelectorAll('.grade-checks input[type="checkbox"]:checked')].map((c) => c.value);
}

function buildCurrentQueryPayload(extra = {}) {
  return {
    virtualFolder: state.virtualFolder,
    dirRec: state.selectedDirRec,
    recursive: true,
    search: $('searchInput').value,
    category: $('categorySelect').value,
    ext: $('extInput').value,
    grades: getActiveGradesFilter(),
    sortBy: $('sortSelect').value,
    page: state.page,
    pageSize: state.pageSize,
    ...extra,
  };
}

async function refreshFileTable() {
  if (!state.loaded) return;
  const tbody = $('fileTableBody');
  try {
    const res = await apiPost('/api/files', buildCurrentQueryPayload());
    state.currentItems = res.items;
    state.totalMatched = res.total;
    state.totalMatchedBytes = res.totalBytes;

    $('queryResultStats').textContent = `${res.total.toLocaleString()} 个文件 · 共 ${fmtBytes(res.totalBytes)}`;
    $('pageInfoText').textContent = `第 ${res.page} / ${res.totalPages} 页`;
    $('prevPageBtn').disabled = res.page <= 1;
    $('nextPageBtn').disabled = res.page >= res.totalPages;

    if (res.items.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="table-empty">当前筛选条件下无匹配文件（可勾选右侧「C级(新系统)」或清空搜索框查看全部）</td></tr>';
      $('pageMasterChk').checked = false;
      updateDockState();
      return;
    }

    tbody.innerHTML = res.items
      .map((f) => {
        const checked = state.checkedRecs.has(f.rec) ? 'checked' : '';
        const activeCls = state.activePreviewRec === f.rec ? 'selected-row' : '';
        const tags = [];
        if (f.isRecycle) tags.push('<span class="tag-mini tag-recycle" title="已通过 $I 元数据还原原文件名">♻️原名</span>');
        if (!f.inUse) tags.push('<span class="tag-mini tag-del">已删</span>');
        if (f.resident) tags.push('<span class="tag-mini" title="常驻 MFT 内联数据，免疫数据区 TRIM">常驻</span>');
        if (f.compressed) tags.push('<span class="tag-mini">LZNT1</span>');

        return `<tr data-rec="${f.rec}" class="${activeCls}">
          <td class="col-chk"><input type="checkbox" class="row-chk" data-rec="${f.rec}" ${checked} /></td>
          <td class="col-grade"><span class="badge badge-${f.grade}">${f.grade}级</span></td>
          <td class="col-name" title="${escHtml(f.name)}">${escHtml(f.name)}${tags.join('')}</td>
          <td class="col-path" title="${escHtml(f.path)}">${escHtml(f.path)}</td>
          <td class="col-size">${fmtBytes(f.size)}</td>
          <td class="col-time">${fmtLocalTime(f.ctime)}</td>
          <td class="col-rec">#${f.rec}</td>
        </tr>`;
      })
      .join('');

    syncPageMasterCheckbox();
    updateDockState();
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="table-empty">查询出错: ${escHtml(err.message)}</td></tr>`;
  }
}

function syncPageMasterCheckbox() {
  if (state.currentItems.length === 0) {
    $('pageMasterChk').checked = false;
    return;
  }
  $('pageMasterChk').checked = state.currentItems.every((f) => state.checkedRecs.has(f.rec));
}

// Live Zero-Write File Preview
async function loadFilePreview(recNo) {
  state.activePreviewRec = recNo;
  document.querySelectorAll('#fileTableBody tr').forEach((tr) => {
    tr.classList.toggle('selected-row', Number(tr.dataset.rec) === recNo);
  });

  $('inspTitle').textContent = `正在只读加载 #${recNo}...`;
  $('inspContentPane').innerHTML = '<div class="empty-hint">正在从原始扇区只读解析并校验结构...</div>';

  try {
    const { preview: pv } = await apiGet(`/api/preview?rec=${recNo}`);
    $('inspTitle').textContent = pv.name;
    $('inspSub').textContent = pv.resolvedPath || '(根目录)';
    $('recoverSingleBtn').classList.remove('hidden');

    // Verdict bar
    const vbar = $('inspVerdictBar');
    vbar.classList.remove('hidden');
    if (pv.empty) {
      vbar.className = 'verdict-bar verdict-warn';
      vbar.textContent = '⚠ 空文件 (0 字节)';
    } else if (pv.validation?.ok === true) {
      vbar.className = 'verdict-bar verdict-ok';
      vbar.textContent = `✓ 结构闭合校验通过 (${pv.validation.kind} · ${pv.validation.why})`;
    } else if (pv.validation?.ok === false) {
      vbar.className = 'verdict-bar verdict-fail';
      vbar.textContent = `✗ 结构校验未通过 (${pv.validation.kind}: ${pv.validation.why})`;
    } else {
      vbar.className = 'verdict-bar verdict-warn';
      vbar.textContent = `ℹ 非零二进制数据 (无特定扩展名校验规则 · SHA256 已就绪)`;
    }

    // Content Tab
    if (pv.empty) {
      $('inspContentPane').innerHTML = '<div class="empty-hint">文件长度为 0 字节，无可预览内容。</div>';
    } else if (pv.previewMode === 'image' && pv.imageDataUrl) {
      $('inspContentPane').innerHTML = `
        <div class="preview-img-box">
          <img src="${pv.imageDataUrl}" alt="${escHtml(pv.name)}" />
          <div class="muted mono">${fmtBytes(pv.effectiveSize)} · 内存直渲（零落盘）</div>
        </div>`;
    } else if (pv.previewMode === 'text' && pv.textContent !== null) {
      $('inspContentPane').innerHTML = `<pre class="preview-code-pre mono">${escHtml(pv.textContent)}</pre>`;
    } else if (pv.previewMode === 'archive' && pv.archiveListing) {
      const rows = pv.archiveListing.items
        .map(
          (it) =>
            `<tr><td class="mono">${escHtml(it.name)}</td><td class="mono" style="text-align:right">${fmtBytes(it.uncompressedSize)}</td></tr>`
        )
        .join('');
      $('inspContentPane').innerHTML = `
        <div class="muted" style="margin-bottom:6px">ZIP/Office 中央目录完整 · 共 ${pv.archiveListing.totalEntries} 个内部条目：</div>
        <table class="mini-table">
          <thead><tr><th>内部路径</th><th style="width:90px;text-align:right">解压大小</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>`;
    } else {
      $('inspContentPane').innerHTML = `
        <div class="muted" style="margin-bottom:6px">二进制格式（前 2 KB 十六进制视图）：</div>
        <pre class="hex-pre mono">${escHtml(pv.hexDump)}</pre>`;
    }

    // Hex Tab
    $('hexViewerPre').textContent = pv.hexDump || '(无字节)';

    // Meta & Runlist Tab
    const bmText = pv.resident
      ? '常驻 MFT 记录内（不占外部簇，免疫数据区 TRIM）'
      : pv.bitmapInfo
        ? `占用簇 ${pv.bitmapInfo.allocated} / 空闲簇 ${pv.bitmapInfo.free}${pv.bitmapInfo.sparse ? ` / 稀疏簇 ${pv.bitmapInfo.sparse}` : ''}`
        : '—';

    const kvs = [
      ['MFT 记录号', `#${pv.rec} (Seq ${pv.seq}) · ${pv.inUse ? '存活 (inUse=1)' : '已删除 (inUse=0)'}`],
      ['可信度分级', `${pv.grade} 级 (${pv.linkState})`],
      ['真实大小', `${fmtBytes(pv.effectiveSize)} (${pv.effectiveSize?.toLocaleString() ?? 0} B)`],
      ['存储形态', pv.resident ? '常驻内联 ($DATA Resident)' : `非常驻 (${pv.totalRuns} 段 Run${pv.compressed ? ' · LZNT1 压缩' : ''}${pv.extentsMerged > 1 ? ` · 合并 ${pv.extentsMerged} 条扩展记录` : ''})`],
      ['$Bitmap 状态', bmText],
      ['创建时间', fmtLocalTime(pv.ctime)],
      ['修改时间', fmtLocalTime(pv.mtime)],
      ['SHA-256', pv.sha256Prefix || '—'],
    ];
    if (pv.recycleMeta) {
      kvs.splice(2, 0, ['回收站删除时间', fmtLocalTime(pv.recycleMeta.deletedAtIso)]);
      kvs.splice(3, 0, ['MFT 现存短名', pv.rawMftName]);
    }

    $('metaKeyValList').innerHTML = kvs
      .map(([k, v]) => `<div class="kv-k">${escHtml(k)}</div><div class="kv-v">${escHtml(v)}</div>`)
      .join('');

    if (pv.resident || !pv.runsPreview?.length) {
      $('runlistTableWrap').innerHTML = '<div class="muted">常驻数据直接存于 $MFT 记录内，无外部物理簇。</div>';
    } else {
      $('runlistTableWrap').innerHTML = `
        <table class="mini-table mono">
          <thead><tr><th>段</th><th>物理起始簇 (LCN)</th><th>簇数</th><th>区间体积</th></tr></thead>
          <tbody>
            ${pv.runsPreview
              .map(
                (r, idx) =>
                  `<tr><td>#${idx}</td><td>${r.sparse ? 'SPARSE (全零虚拟簇)' : r.lcn}</td><td>${r.count}</td><td>${fmtBytes(r.count * 4096)}</td></tr>`
              )
              .join('')}
          </tbody>
        </table>`;
    }
  } catch (err) {
    $('inspContentPane').innerHTML = `<div class="empty-hint">预览读取失败: ${escHtml(err.message)}</div>`;
  }
}

// Modal Helper
function showModal(title, htmlContent, openDirPath = null) {
  $('modalTitle').textContent = title;
  $('modalBody').innerHTML = htmlContent;
  const openBtn = $('modalOpenDirBtn');
  if (openDirPath) {
    openBtn.classList.remove('hidden');
    openBtn.onclick = () => apiPost('/api/open-explorer', { path: openDirPath });
  } else {
    openBtn.classList.add('hidden');
  }
  $('modalBackdrop').classList.remove('hidden');
}

// Extraction runner
async function executeExtraction(payload) {
  if (!checkSafetyFenceUi()) return;
  setBusy(true);
  try {
    const { report } = await apiPost('/api/extract', payload);
    const s = report.summary;
    const html = `
      <p><strong>${report.canceled ? '⚠ 抽取已中途停止（已完成部分均完整落盘）' : '✅ 文件恢复与结构对账全部完成'}</strong></p>
      <div class="kv-list mt-12">
        <div class="kv-k">输出目录</div><div class="kv-v">${escHtml(report.outDir)}</div>
        <div class="kv-k">成功恢复文件</div><div class="kv-v">${s.extractedFiles.toLocaleString()} 个 (${s.extractedMB} MB)</div>
        <div class="kv-k">常驻 / 压缩 / 稀疏</div><div class="kv-v">常驻 ${s.residentExtracted} · LZNT1 ${s.compressedExtracted} · 稀疏 ${s.sparseExtracted}</div>
        <div class="kv-k">分级对账自检</div><div class="kv-v">${report.selfAudit.passed ? '✓ 分级合计与实际落盘字节 100% 吻合' : '✗ 未通过'}</div>
        <div class="kv-k">A / D / B / C 级分布</div><div class="kv-v">A=${report.grades.A.count} · D=${report.grades.D.count} · B=${report.grades.B.count} · C=${report.grades.C.count}</div>
        <div class="kv-k">阻断已覆盖/冲突</div><div class="kv-v">全零簇跳过 ${report.rejected.overwrittenAllZero} · $Bitmap 簇冲突阻断 ${report.rejected.clusterCollisionDeleted}</div>
        <div class="kv-k">耗时</div><div class="kv-v">${(report.elapsedMs / 1000).toFixed(2)} 秒</div>
      </div>`;
    showModal('数据恢复与完整性对账报告', html, report.outDir);
  } catch (err) {
    showModal('恢复执行出错', `<p style="color:#fca5a5">${escHtml(err.message)}</p>`);
  } finally {
    setBusy(false);
  }
}

// Switch Left/Center Workspace Modes
function switchMode(mode) {
  state.activeMode = mode;
  document.querySelectorAll('.mode-tab').forEach((b) => b.classList.toggle('active', b.dataset.mode === mode));
  $('leftExplorerPanel').classList.toggle('hidden', mode !== 'explorer');
  $('leftUsnPanel').classList.toggle('hidden', mode !== 'usn');
  $('leftCarvePanel').classList.toggle('hidden', mode !== 'carve');

  $('centerExplorerView').classList.toggle('hidden', mode !== 'explorer');
  $('centerUsnView').classList.toggle('hidden', mode !== 'usn');
  $('centerCarveView').classList.toggle('hidden', mode !== 'carve');
}

function renderUsnTable() {
  const kw = ($('usnSearchInput').value || '').trim().toLowerCase();
  const list = kw
    ? state.usnEvents.filter((e) => e.fullPath.toLowerCase().includes(kw))
    : state.usnEvents;
  $('usnSummaryText').textContent = `显示 ${list.length} / ${state.usnEvents.length} 条变更事件（点击存活或未覆盖条目可直接在右侧预览）`;

  const tbody = $('usnTableBody');
  if (list.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="table-empty">无匹配 USN 日志记录</td></tr>';
    return;
  }

  tbody.innerHTML = list
    .slice(0, 400)
    .map((ev) => {
      const stateBadge =
        ev.mftState === 'DELETED_INTACT'
          ? '<span class="badge badge-D">槽位未覆盖·可救</span>'
          : ev.mftState === 'LIVE'
            ? '<span class="badge badge-A">当前存活</span>'
            : '<span class="badge badge-C">槽位已复用</span>';
      return `<tr data-rec="${ev.rec}" data-state="${ev.mftState}">
        <td class="mono muted">${fmtLocalTime(ev.timestamp)}</td>
        <td><span class="pill pill-amber">${escHtml(ev.reasons.join('+'))}</span></td>
        <td title="${escHtml(ev.name)}">${ev.isDir ? '📁 ' : ''}${escHtml(ev.name)}</td>
        <td class="muted" title="${escHtml(ev.fullPath)}">${escHtml(ev.fullPath)}</td>
        <td>${stateBadge}</td>
        <td class="mono muted">#${ev.rec}:${ev.seq}</td>
      </tr>`;
    })
    .join('');
}

// Wire DOM Events
function bindEvents() {
  $('refreshVolBtn').addEventListener('click', loadVolumes);
  $('volumeSelect').addEventListener('change', autoAdjustSafeOutDir);
  $('outDirInput').addEventListener('input', updateDockState);

  $('scanBtn').addEventListener('click', async () => {
    setBusy(true);
    state.checkedRecs.clear();
    try {
      const { data } = await apiPost('/api/scan', {
        volume: $('volumeSelect').value,
        formatTime: getFormatTimeIso(),
      });
      renderSessionSummary(data);
      await loadRootTree();
      state.page = 1;
      await refreshFileTable();
    } catch (err) {
      showModal('扫描卷失败', `<p style="color:#fca5a5">${escHtml(err.message)}</p><p class="muted mt-8">提示：读取 Windows 原始卷（如 \\\\.\\C:）需要管理员权限。请通过桌面管理员启动器 <code>NTFSRecoveryStudio.exe</code> 打开。</p>`);
    } finally {
      setBusy(false);
    }
  });

  $('regradeBtn').addEventListener('click', async () => {
    if (!state.loaded) return;
    const { data } = await apiPost('/api/regrade', { formatTime: getFormatTimeIso() });
    renderSessionSummary(data);
    await loadRootTree();
    state.page = 1;
    await refreshFileTable();
  });

  $('cancelBtn').addEventListener('click', () => apiPost('/api/cancel'));

  // Mode tabs
  document.querySelectorAll('.mode-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchMode(btn.dataset.mode));
  });

  // Inspector tabs
  document.querySelectorAll('.insp-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.insp-tab').forEach((b) => b.classList.toggle('active', b === btn));
      const tab = btn.dataset.itab;
      $('inspContentPane').classList.toggle('hidden', tab !== 'content');
      $('inspHexPane').classList.toggle('hidden', tab !== 'hex');
      $('inspMetaPane').classList.toggle('hidden', tab !== 'meta');
    });
  });

  // Smart views & KPI quick filters
  document.querySelectorAll('#smartViews .tree-item').forEach((el) => {
    el.addEventListener('click', () => {
      document.querySelectorAll('.tree-item.active, .dir-row.active').forEach((x) => x.classList.remove('active'));
      el.classList.add('active');
      state.virtualFolder = el.dataset.vfolder;
      state.selectedDirRec = null;
      $('currentScopeLabel').textContent = el.querySelector('span').textContent;
      state.page = 1;
      refreshFileTable();
    });
  });

  document.querySelectorAll('.kpi-card.clickable').forEach((card) => {
    card.addEventListener('click', () => {
      if (!state.loaded) return;
      switchMode('explorer');
      const q = card.dataset.quick;
      if (q === 'GRADE_A') {
        document.querySelectorAll('.grade-checks input').forEach((c) => {
          c.checked = c.value === 'A';
        });
        document.querySelector('#smartViews [data-vfolder="ALL"]').click();
      } else {
        document.querySelectorAll('.grade-checks input').forEach((c) => {
          c.checked = c.value !== 'C';
        });
        const target = document.querySelector(`#smartViews [data-vfolder="${q}"]`);
        if (target) target.click();
      }
    });
  });

  // Filter inputs (debounced search)
  let searchTimer = null;
  const triggerFilter = () => {
    state.page = 1;
    refreshFileTable();
  };
  $('searchInput').addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(triggerFilter, 180);
  });
  $('extInput').addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(triggerFilter, 180);
  });
  $('categorySelect').addEventListener('change', triggerFilter);
  $('sortSelect').addEventListener('change', triggerFilter);
  document.querySelectorAll('.grade-checks input').forEach((c) => c.addEventListener('change', triggerFilter));

  // Pagination
  $('prevPageBtn').addEventListener('click', () => {
    if (state.page > 1) {
      state.page--;
      refreshFileTable();
    }
  });
  $('nextPageBtn').addEventListener('click', () => {
    state.page++;
    refreshFileTable();
  });

  // Table row click & checkbox click
  $('fileTableBody').addEventListener('click', (e) => {
    const chk = e.target.closest('.row-chk');
    if (chk) {
      const rec = Number(chk.dataset.rec);
      if (chk.checked) state.checkedRecs.add(rec);
      else state.checkedRecs.delete(rec);
      syncPageMasterCheckbox();
      updateDockState();
      e.stopPropagation();
      return;
    }
    const tr = e.target.closest('tr[data-rec]');
    if (tr) {
      loadFilePreview(Number(tr.dataset.rec));
    }
  });

  $('pageMasterChk').addEventListener('change', (e) => {
    const on = e.target.checked;
    for (const f of state.currentItems) {
      if (on) state.checkedRecs.add(f.rec);
      else state.checkedRecs.delete(f.rec);
    }
    document.querySelectorAll('.row-chk').forEach((c) => {
      c.checked = on;
    });
    updateDockState();
  });

  $('selectAllFilteredBtn').addEventListener('click', async () => {
    if (!state.loaded) return;
    const res = await apiPost('/api/files', buildCurrentQueryPayload({ exportIdsOnly: true }));
    for (const r of res.recs) state.checkedRecs.add(r);
    document.querySelectorAll('.row-chk').forEach((c) => {
      if (state.checkedRecs.has(Number(c.dataset.rec))) c.checked = true;
    });
    syncPageMasterCheckbox();
    updateDockState();
  });

  $('clearSelectionBtn').addEventListener('click', () => {
    state.checkedRecs.clear();
    document.querySelectorAll('.row-chk').forEach((c) => (c.checked = false));
    $('pageMasterChk').checked = false;
    updateDockState();
  });

  // Single file recover
  $('recoverSingleBtn').addEventListener('click', () => {
    if (state.activePreviewRec === null) return;
    executeExtraction({
      outDir: $('outDirInput').value.trim(),
      selectedRecs: [state.activePreviewRec],
      includeDeleted: true,
    });
  });

  // Selected files recover
  $('extractSelectedBtn').addEventListener('click', () => {
    if (state.checkedRecs.size === 0) return;
    executeExtraction({
      outDir: $('outDirInput').value.trim(),
      selectedRecs: [...state.checkedRecs],
      includeDeleted: true,
    });
  });

  // Filtered batch recover
  $('extractFilteredBtn').addEventListener('click', async () => {
    const res = await apiPost('/api/files', buildCurrentQueryPayload({ exportIdsOnly: true }));
    if (res.recs.length === 0) return;
    executeExtraction({
      outDir: $('outDirInput').value.trim(),
      selectedRecs: res.recs,
      includeDeleted: true,
    });
  });

  // Folder picker & Explorer
  $('pickFolderBtn').addEventListener('click', async () => {
    const { folder } = await apiPost('/api/pick-folder', { initialDir: $('outDirInput').value.trim() });
    if (folder) {
      $('outDirInput').value = folder;
      updateDockState();
    }
  });

  $('openExplorerBtn').addEventListener('click', async () => {
    try {
      await apiPost('/api/open-explorer', { path: $('outDirInput').value.trim() });
    } catch (err) {
      showModal('提示', `<p>${escHtml(err.message)}（执行恢复时会自动创建该目录）</p>`);
    }
  });

  // $I30 + INDX Slack deep audit on selected folder
  $('auditDirIndexBtn').addEventListener('click', async () => {
    if (!state.loaded) return;
    const dirRec = state.selectedDirRec ?? 5;
    setBusy(true);
    try {
      const { walk } = await apiPost('/api/index-walk', { dirRec, maxDepth: 8 });
      const s = walk.stats;
      const slackRows = walk.entries
        .filter((e) => e.fromSlack || e.state === 'DELETED_RECOVERABLE' || e.state === 'REC_REUSED')
        .slice(0, 40)
        .map(
          (e) =>
            `<tr><td class="mono">${escHtml(e.state)}${e.fromSlack ? ' (Slack)' : ''}</td><td>${escHtml(e.path)}</td><td class="mono">#${e.rec}</td></tr>`
        )
        .join('');
      showModal(
        `$I30 目录索引与 INDX 残余空间审计 (#${dirRec} ${walk.rootPath || '根目录'})`,
        `<div class="kv-list">
          <div class="kv-k">扫描目录 / INDX块</div><div class="kv-v">${s.dirsScanned} 目录 / ${s.indxBlocksRead} 个 4KB 块 (Fixup错误 ${s.indxFixupErrors})</div>
          <div class="kv-k">可读子目录 / 文件</div><div class="kv-v">${s.dirsReadable} 目录 / ${s.filesOk} 文件</div>
          <div class="kv-k">INDX 尾部残余挖出</div><div class="kv-v">${s.slackRecovered} 条已从活跃 B-Tree 移出的历史记录</div>
          <div class="kv-k">记录被新系统复用</div><div class="kv-v">${s.recReused} 条 · 空目录 ${s.dirEmptyOrLost} 个</div>
        </div>
        ${slackRows ? `<div class="section-caption mt-12">残余空间 / 已删 / 复用样本</div><table class="mini-table"><thead><tr><th>状态</th><th>路径</th><th>#MFT</th></tr></thead><tbody>${slackRows}</tbody></table>` : ''}`
      );
    } catch (err) {
      showModal('$I30 索引审计出错', `<p style="color:#fca5a5">${escHtml(err.message)}</p>`);
    } finally {
      setBusy(false);
    }
  });

  // USN Journal Runner
  $('runUsnBtn').addEventListener('click', async () => {
    if (!state.loaded) {
      showModal('提示', '<p>请先点击顶部「⚡ 扫描 $MFT」加载卷目录结构，再解析 USN 时间线。</p>');
      return;
    }
    setBusy(true);
    try {
      const { usn } = await apiPost('/api/usn', { tailMB: Number($('usnTailMb').value || 16) });
      state.usnEvents = usn.events || [];
      renderUsnTable();
    } catch (err) {
      showModal('USN 日志解析失败', `<p style="color:#fca5a5">${escHtml(err.message)}</p>`);
    } finally {
      setBusy(false);
    }
  });
  $('usnSearchInput').addEventListener('input', renderUsnTable);
  $('usnTableBody').addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-rec]');
    if (tr && tr.dataset.state !== 'MISSING') {
      loadFilePreview(Number(tr.dataset.rec));
    }
  });

  // Raw Free-Space Carver Runner
  $('runCarveBtn').addEventListener('click', async () => {
    if (!state.loaded) {
      showModal('提示', '<p>请先点击顶部「⚡ 扫描 $MFT」加载卷几何与 $Bitmap 位图。</p>');
      return;
    }
    if (!checkSafetyFenceUi()) return;
    setBusy(true);
    try {
      const carveDir = `${$('outDirInput').value.trim()}\\carved_signatures`;
      const { report } = await apiPost('/api/carve', {
        outDir: carveDir,
        startLcn: Number($('carveStartLcn').value || 0),
        maxScanMB: Number($('carveMaxMb').value || 512),
        maxFiles: Number($('carveMaxFiles').value || 200),
      });
      $('carveSummaryText').textContent = `已扫描空闲簇 ${report.scannedFreeMB} MB (停于 LCN ${report.lastLcn}) · 雕刻恢复 ${report.carvedCount} 个结构闭合文件 → ${report.outDir}`;
      $('carveStartLcn').value = report.lastLcn; // Allow continuing from last LCN on next click!
      const tbody = $('carveTableBody');
      if (report.files.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" class="table-empty">该段空闲簇区间内未检出完整签名文件，可直接再次点击继续向后扫描下一段 LCN</td></tr>';
      } else {
        tbody.innerHTML = report.files
          .map(
            (f) =>
              `<tr><td><span class="badge badge-A">.${escHtml(f.ext)}</span></td><td class="mono">${f.lcn}</td><td class="mono">${fmtBytes(f.size)}</td><td class="mono muted">${escHtml(f.outPath)}</td></tr>`
          )
          .join('');
      }
      showModal(
        '空闲簇裸签名雕刻完成',
        `<p>共扫描 <strong>${report.scannedFreeMB} MB</strong> 未分配空间，雕刻并校验通过 <strong>${report.carvedCount}</strong> 个文件（耗时 ${(report.elapsedMs / 1000).toFixed(1)}s）。</p><p class="muted mt-8">起始簇号已自动推进至 LCN <code>${report.lastLcn}</code>，便于分段继续深扫。</p>`,
        report.outDir
      );
    } catch (err) {
      showModal('空闲簇雕刻出错', `<p style="color:#fca5a5">${escHtml(err.message)}</p>`);
    } finally {
      setBusy(false);
    }
  });

  $('modalCloseBtn').addEventListener('click', () => $('modalBackdrop').classList.add('hidden'));
  $('modalOkBtn').addEventListener('click', () => $('modalBackdrop').classList.add('hidden'));
}

// Initialize App
(async function main() {
  initSse();
  bindEvents();
  await loadVolumes();
})();
