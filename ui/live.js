'use strict';

window.StudioLive = {
  async connect(ui) {
    async function request(path, options) {
      const response = await fetch('/api/v1' + path, options);
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Yêu cầu không hợp lệ.');
      return data;
    }

    let config;
    try {
      config = await request('/config');
      if (config.application !== 'SBOM Studio') return false;
    } catch {
      return false;
    }

    const {routes, routeNames, modes, engineNames, severityColors, escape, pill, btn, link, pageHead,
      card, table, metric, select, search, rowDetail, showDialog, toggleMenu, notify, formatTime} = ui;
    const main = document.querySelector('#main');
    const dialog = document.querySelector('#dialog');
    let workspace = {projects: [], releases: [], analyses: []};
    let row = null;
    let target = 'preview';
    let selectedRelease;
    let comparison = null;
    let benchmark = null;
    let activeSuiteId = 'census-v51';
    let activeScanner = 'trivy';
    let baScanner = 'osv';
    let baJsonOpen = false;
    let baAfterDocTab = 'sbom';
    let sbomDiffCache = {};
    let jarTreeCache = {};
    let jarEntryCache = {};
    let jarExpanded = new Set(['META-INF']);
    let jarFilter = 'all';
    let jarSearch = '';
    let jarSelectedPath = '';
    let jarUploadPreview = null;
    let suiteCache = {};
    let timer;
    let generation = 0;

    const stages = {queued: 'Đang chờ', running: 'Đang phân tích', complete: 'Hoàn tất', failed: 'Lỗi'};
    const accent = {
      'Newly detected': 'green', 'Potential false alert': 'amber', Uncertain: 'amber',
      Unassessed: 'neutral', Unchanged: 'neutral', 'All candidates affected': '',
      affected: 'red', not_affected: 'green', resolved_with_pedigree: 'green', resolved: 'green', in_triage: 'amber',
      SINGLETON: 'green', ADVISORY_EQUIVALENT: 'green', ADVISORY_AMBIGUOUS: 'amber', UNASSESSED: 'neutral',
    };
    const eqLabels = {
      SINGLETON: '1 phiên bản duy nhất',
      ADVISORY_EQUIVALENT: 'Cùng tập CVE',
      ADVISORY_AMBIGUOUS: 'Khác tập CVE',
      UNASSESSED: 'Chưa đối chiếu',
    };
    const vexLabels = {
      affected: 'Affected (Có lỗi)',
      resolved_with_pedigree: 'Backport đã vá',
      not_affected: 'Not Affected (Sạch)',
      resolved: 'Đã vá',
      in_triage: 'In Triage (Cần rà soát)',
    };
    const policyLabels = {
      P4_representative_vex: 'P4 · Đại diện + bằng chứng định danh, bản vá và VEX',
      P3_representative_pedigree: 'P3 · Đại diện + bằng chứng định danh và bản vá',
      P2_multi_version: 'P2 · Một phiên bản cho mỗi nhóm cảnh báo',
      P1_conservative: 'P1 · Đại diện nhóm có nhiều cảnh báo nhất',
    };
    const issues = {
      SCHEMA: 'Schema', MISSING_VERSION: 'Thiếu version', INEXACT_VERSION: 'Version không chính xác',
      MISSING_PURL: 'Thiếu PURL', PURL_CONFLICT: 'Mâu thuẫn PURL', INVALID_PURL: 'PURL không hợp lệ',
      DUPLICATE_REF: 'Trùng bom-ref', DUPLICATE_COMPONENT: 'Component trùng',
      UNSUPPORTED_ECOSYSTEM: 'Ngoài phạm vi Maven', UNSUPPORTED_FORMAT: 'Định dạng không hỗ trợ',
      UNRESOLVED_REF: 'Cạnh chưa phân giải', DEPENDENCIES_UNKNOWN: 'Phụ thuộc chưa khai báo',
      REGISTRY_ABSENT: 'Không có trên Maven Central', REGISTRY_UNAVAILABLE: 'Chưa xác minh registry',
      ARTIFACT_CONFLICT: 'Mâu thuẫn với JAR', ENGINE_UNAVAILABLE: 'Trạng thái fingerprint',
      INVALID_JAR: 'JAR không hợp lệ', JAR_SCOPE: 'Phạm vi JAR',
    };

    function post(path, body) {
      return request(path, body instanceof FormData ? {method: 'POST', body} :
        {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    }

    function route() {
      const key = location.hash.slice(1);
      return Object.hasOwn(routeNames, key) ? key : 'overview';
    }

    function go(page) {
      if (location.hash === '#' + page) render();
      else location.hash = page;
    }

    async function refresh() {
      workspace = await request('/workspace');
    }

    async function loadSuite(id) {
      if (suiteCache[id]) return suiteCache[id];
      try {
        const res = await request('/research/suites/' + id);
        suiteCache[id] = res;
        return res;
      } catch (err) {
        suiteCache[id] = {id, error: err.message};
        return suiteCache[id];
      }
    }

    async function openAnalysis(id, page = 'overview') {
      const tracking = ++generation;
      clearTimeout(timer);
      const latest = await request('/analyses/' + id);
      if (tracking !== generation) return;
      row = latest;
      target = 'preview';
      baJsonOpen = false;
      baAfterDocTab = 'sbom';
      jarExpanded = new Set(['META-INF']);
      jarFilter = 'all';
      jarSearch = '';
      jarSelectedPath = '';
      localStorage.setItem('sbom-studio-live-selection', id);
      go(page);
      watch(tracking);
    }

    function formatBytes(bytes) {
      const n = Number(bytes || 0);
      if (n < 1024) return `${n} B`;
      if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
      return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    }

    const RELOC_RE = /(?:shaded|relocat|repackaged|shadow|thirdparty|third_party|bundled|vendor|internal)/i;

    function buildJarTrie(entries) {
      const root = {name: '', path: '', isDir: true, size: 0, fileCount: 0, classCount: 0, hasReloc: false, children: new Map()};
      for (const [entryPath, size] of entries || []) {
        const parts = entryPath.split('/').filter(Boolean);
        let cur = root;
        const isCls = entryPath.toLowerCase().endsWith('.class');
        const reloc = RELOC_RE.test(entryPath);
        cur.fileCount += 1;
        if (isCls) cur.classCount += 1;
        if (reloc) cur.hasReloc = true;
        let acc = '';
        for (let i = 0; i < parts.length; i++) {
          const part = parts[i];
          const isFile = i === parts.length - 1;
          acc = acc ? `${acc}/${part}` : part;
          let child = cur.children.get(part);
          if (!child) {
            child = {name: part, path: acc, isDir: !isFile, size: isFile ? size : 0, fileCount: 0, classCount: 0, hasReloc: false, children: new Map()};
            cur.children.set(part, child);
          }
          child.fileCount += 1;
          if (isCls) child.classCount += 1;
          if (reloc && !isFile && RELOC_RE.test(acc)) child.hasReloc = true;
          cur = child;
        }
      }
      return root;
    }

    function compactDir(node) {
      let cur = node;
      let label = node.name;
      while (cur.isDir && cur.children.size === 1) {
        const only = [...cur.children.values()][0];
        if (!only.isDir) break;
        label += '/' + only.name;
        cur = only;
      }
      return {label, node: cur};
    }

    function filterJarEntries(entries, filter, query) {
      const q = (query || '').trim().toLowerCase();
      return (entries || []).filter(([p]) => {
        const low = p.toLowerCase();
        if (filter === 'meta' && !(low.startsWith('meta-inf/') || low.endsWith('pom.properties') || low.endsWith('pom.xml'))) return false;
        if (filter === 'reloc' && !RELOC_RE.test(p)) return false;
        if (filter === 'class' && !low.endsWith('.class')) return false;
        if (filter === 'nested' && !low.endsWith('.jar')) return false;
        if (q && !low.includes(q)) return false;
        return true;
      });
    }

    function fileTag(path) {
      const low = path.toLowerCase();
      if (low.endsWith('pom.properties') || low.endsWith('pom.xml') || low.endsWith('manifest.mf')) return '<span class="tree-tag meta">META</span>';
      if (low.endsWith('.jar')) return '<span class="tree-tag jar">JAR</span>';
      if (low.endsWith('.class')) return '<span class="tree-tag">CLASS</span>';
      return '<span class="tree-tag">FILE</span>';
    }

    function renderJarTreeList(treeData, expandedSet, selectedPath, opts = {}) {
      const filter = opts.filter || 'all';
      const query = (opts.query || '').trim();
      const toggleAction = opts.toggleAction || 'live-jar-toggle';
      const selectAction = opts.selectAction || 'live-jar-select';
      const filtered = filterJarEntries(treeData.entries, filter, query);
      if (!filtered.length) return '<p class="empty">Không có tệp nào khớp bộ lọc hiện tại.</p>';

      if (query || filter === 'class') {
        const cap = 250;
        const shown = filtered.slice(0, cap);
        return shown.map(([p, sz]) =>
          `<button class="tree-row${selectedPath === p ? ' selected' : ''}" type="button" data-action="${selectAction}" data-value="${escape(p)}">
            ${fileTag(p)}<span class="tree-name" title="${escape(p)}">${escape(p)}</span><span class="tree-meta">${formatBytes(sz)}</span>
          </button>`
        ).join('') + (filtered.length > cap ? `<p class="muted" style="padding:8px 10px">Hiển thị ${cap}/${filtered.length} kết quả khớp. Nhập từ khóa chi tiết hơn để thu hẹp.</p>` : '');
      }

      const trie = filter === 'all' && opts.trie ? opts.trie : buildJarTrie(filtered);
      const autoExpandAll = filter !== 'all' && filtered.length <= 200;
      const lines = [];
      const MAX_PER_DIR = 160;

      function walk(dirNode, depth) {
        const items = [...dirNode.children.values()].sort((a, b) => {
          if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
          if (a.name === 'META-INF') return -1;
          if (b.name === 'META-INF') return 1;
          return a.name.localeCompare(b.name);
        });
        const shown = items.slice(0, MAX_PER_DIR);
        for (const item of shown) {
          if (item.isDir) {
            const {label, node: targetDir} = compactDir(item);
            const open = autoExpandAll || expandedSet.has(targetDir.path);
            const relocBadge = RELOC_RE.test(targetDir.path) ? '<span class="tree-tag reloc">Relocated</span>' : '';
            lines.push(
              `<button class="tree-row" type="button" style="padding-left:${depth * 14 + 8}px" data-action="${toggleAction}" data-value="${escape(targetDir.path)}">
                <span class="tree-caret">${open ? '▾' : '▸'}</span><span class="tree-tag dir">DIR</span>
                <span class="tree-name" title="${escape(targetDir.path)}/">${escape(label)}/</span>
                ${relocBadge}<span class="tree-meta">${targetDir.fileCount} tệp</span>
              </button>`
            );
            if (open) walk(targetDir, depth + 1);
          } else {
            lines.push(
              `<button class="tree-row${selectedPath === item.path ? ' selected' : ''}" type="button" style="padding-left:${depth * 14 + 22}px" data-action="${selectAction}" data-value="${escape(item.path)}">
                ${fileTag(item.path)}<span class="tree-name" title="${escape(item.path)}">${escape(item.name)}</span>
                <span class="tree-meta">${formatBytes(item.size)}</span>
              </button>`
            );
          }
        }
        if (items.length > MAX_PER_DIR) {
          lines.push(`<div class="muted" style="padding:4px 10px 4px ${(depth + 1) * 14 + 8}px;font-size:11px">… và ${items.length - MAX_PER_DIR} mục khác (dùng ô tìm kiếm để lọc nhanh)</div>`);
        }
      }
      walk(trie, 0);
      return lines.join('');
    }

    async function loadJarTree(id) {
      if (jarTreeCache[id]) return jarTreeCache[id];
      jarTreeCache[id] = {loading: true};
      try {
        const data = await request(`/analyses/${id}/jar-tree`);
        jarTreeCache[id] = {tree: data, trie: buildJarTrie(data.entries)};
      } catch (err) {
        jarTreeCache[id] = {error: err.message};
      }
      return jarTreeCache[id];
    }

    async function loadJarEntry(id, path) {
      const key = `${id}:${path}`;
      if (jarEntryCache[key]) return jarEntryCache[key];
      jarEntryCache[key] = {loading: true};
      try {
        jarEntryCache[key] = await request(`/analyses/${id}/jar-entry?` + new URLSearchParams({path}));
      } catch (err) {
        jarEntryCache[key] = {error: err.message};
      }
      return jarEntryCache[key];
    }

    async function loadSbomDiff() {
      if (!row || row.status !== 'complete') return null;
      const key = `${row.id}:${row.revision}:${target}`;
      if (sbomDiffCache[key]) return sbomDiffCache[key];
      const data = await request(`/analyses/${row.id}/sbom-diff?target=${target}`);
      sbomDiffCache[key] = data;
      return data;
    }

    function sevTone(sev) {
      const s = String(sev || '').toLowerCase();
      if (s === 'critical') return 'red';
      if (s === 'high') return 'amber';
      return 'neutral';
    }

    function formatCvePills(ids, tone, prefix = '') {
      if (!ids?.length) return '<span class="muted">—</span>';
      return `<div class="cve-list">${ids.map(id => status(prefix + id, tone)).join('')}</div>`;
    }

    function watch(tracking) {
      if (!row || !['queued', 'running'].includes(row.status)) return;
      const id = row.id;
      timer = setTimeout(async () => {
        try {
          const latest = await request('/analyses/' + id);
          if (tracking !== generation) return;
          row = latest;
          if (row.status === 'complete' || row.status === 'failed') await refresh();
          if (tracking !== generation) return;
          if (!['new', 'lab', 'settings'].includes(route()) && !dialog.open) render();
          watch(tracking);
        } catch (err) {
          notify(err.message);
        }
      }, 850);
    }

    function context() {
      return row ? escape(row.project_name) + ' · ' + escape(row.release_name) : 'Java / Maven';
    }

    function coreLabel(version) {
      return version ? 'Lõi ' + escape(version) : 'Chưa ghi phiên bản lõi';
    }

    function status(label, tone = '') {
      return pill(label, tone);
    }

    function choice() {
      return select('live-target', [['preview', 'Bản xem trước'], ['approved', 'Bản đã duyệt']], target, 'Revision đang xem');
    }

    function available(title, controls = '') {
      if (row?.status === 'complete') return '';
      const name = row ? stages[row.status] : 'Chưa có phân tích';
      const description = row?.error || (row ? 'Workspace đang xử lý lượt phân tích.' : 'Tạo project và release rồi tải SBOM hoặc JAR lên.');
      return pageHead(title, context(), controls) + card(name, '', `<p class="empty">${escape(description)}</p>`,
        row && row.status !== 'failed' ? '' : link('+ Phân tích mới', 'new', 'button primary'));
    }

    function overhead() {
      return btn('↓ Xuất SBOM / VEX', 'live-exports') + link('+ Phân tích mới', 'new', 'button primary');
    }

    function countReady(items) {
      return items.filter(c => c.ready).length;
    }

    function clip(value, length = 12) {
      return value ? escape(value.slice(0, length)) + '…' : 'Chưa cấu hình';
    }

    function outerCard(outer) {
      if (!outer) return '';
      return card(
        'Danh tính gói phân phối ngoài (metadata.component)',
        outer.gav ? `${outer.tier === 'intrinsic' ? 'Dấu vết nội tại JAR' : 'Tra checksum'} · Tin cậy: ${outer.confidence}` : 'Chưa chốt GAV gói ngoài',
        `<dl class="dl">
          <dt>GAV nhận diện</dt><dd><code>${escape(outer.gav || 'Không xác định')}</code></dd>
          <dt>Cơ sở</dt><dd>${escape(outer.reason || 'Không đủ metadata gói ngoài')}</dd>
          <dt>SHA-256</dt><dd><code>${clip(outer.digests?.sha256, 20)}</code></dd>
        </dl>`
      );
    }

    function overview() {
      const unavailable = available('Tổng quan SBOM', link('+ Phân tích mới', 'new', 'button primary'));
      if (unavailable) return unavailable;
      const {audit, baseline, variants, impact, scan_error: scanError, proposals, outer_identity: outer, vex_evidence: vex = [], emission_policy: ep, before_after: ba} = row.payload;
      const items = variants[target].components;
      const score = impact[target];
      const filename = Object.values(row.config.inputs).map(file => file.name).join(' + ');
      const baBefore = ba?.before;
      const baAfter = ba?.after?.[target];
      const afterItems = baAfter?.components || items;
      const ready = countReady(afterItems);
      const primarySc = baAfter ? Object.keys(baAfter.scanner_diff || {}).find(k => baAfter.scanner_diff[k]?.available && !baAfter.scanner_diff[k]?.error) : null;
      const primaryDiff = primarySc ? baAfter.scanner_diff[primarySc] : null;
      const primaryAfterActive = primaryDiff ? (primaryDiff.after_confirmed_count + primaryDiff.after_in_triage_count) : null;
      const primaryFiltered = primaryDiff ? new Set([...(primaryDiff.suppressed_by_vex || []), ...(primaryDiff.removed_or_suppressed || [])]).size : 0;
      const backportCount = vex.filter(v => v.state === 'resolved_with_pedigree').length;
      const notAffectedCount = vex.filter(v => v.state === 'not_affected').length;
      const cleanCount = backportCount + notAffectedCount;
      const cleanLabel = backportCount && !notAffectedCount ? 'đã vá / backport' : (!backportCount && notAffectedCount ? 'không ảnh hưởng' : 'sạch / đã vá');
      const totals = table(['Chỉ số', 'Trước khôi phục', 'Sau khôi phục'], [
        ['Component trong SBOM', baBefore ? baBefore.component_count : (baseline ? audit.components.length : '—'), afterItems.length],
        ['Đủ tọa độ để quét', baBefore ? countReady(baBefore.components || []) : (baseline ? countReady(audit.components) : '—'), ready],
        [primarySc ? `Lỗ hổng (${primarySc.toUpperCase()} + VEX)` : 'Cặp component–advisory', primaryDiff ? primaryDiff.before_count : (baseline && !scanError ? score.totals.before : '—'), primaryDiff ? `${primaryAfterActive} (${primaryDiff.after_confirmed_count} khẳng định · ${primaryDiff.after_in_triage_count} triage · ${primaryFiltered} lọc VEX)` : (scanError ? '—' : score.totals.after)],
        ['Bằng chứng VEX mức method', '—', vex.length],
      ]);
      const waiting = proposals.filter(p => !row.decisions[p.id] || row.decisions[p.id].action === 'defer');
      return pageHead('Tổng quan SBOM', context(), overhead()) +
        `<section class="hero"><div><div class="hero-kicker">Phân tích hiện tại</div><h2>${escape(filename)}</h2></div>
        <div class="actions">${link('⇄ Xem Trước / Sau', 'before-after', 'button primary')}${row.config?.inputs?.jar ? link('◰ Cấu trúc JAR', 'jar-explorer') : ''}${link('Mở SBOM Audit →', 'audit')}</div></section>
        <div class="grid metrics">${metric('▤','Component (Trước → Sau)',baBefore && baAfter ? `${baBefore.component_count} → ${baAfter.component_count}` : afterItems.length, baAfter ? `+${baAfter.component_diff.added_count} ẩn / mới khôi phục` : (baseline ? `${audit.components.length} trong SBOM gốc` : 'Inventory từ JAR'))}
        ${metric('✓','Đủ dữ liệu để quét',afterItems.length ? Math.round(ready / afterItems.length * 100) + '%' : '—', `${ready}/${afterItems.length} component`, 'green')}
        ${metric('◈','Bằng chứng Method-VEX',vex.filter(v => v.state !== 'in_triage').length || vex.length, `${cleanCount} ${cleanLabel} · ${vex.filter(v => v.state === 'affected').length} xác nhận lỗi`, 'green')}
        ${metric('↑', primarySc ? `CVE Trước → Sau (${primarySc.toUpperCase()})` : 'Phát hiện advisory', primaryDiff ? `${primaryDiff.before_count} → ${primaryAfterActive}` : (scanError ? '—' : score.totals.after), primaryDiff ? `${primaryDiff.after_confirmed_count} khẳng định · ${primaryDiff.after_in_triage_count} triage · −${primaryFiltered} đã lọc VEX` : 'Cặp component–advisory', primaryDiff && !primaryDiff.after_confirmed_count ? 'green' : 'red')}</div>
        ${outer ? `<div class="section-gap">${outerCard(outer)}</div>` : ''}
        <div class="grid two section-gap">${card('Tác động của khôi phục (Trước vs Sau)', `Snapshot OSV Maven · ${clip(row.config.snapshot?.sha256)}`,
          (scanError ? `<p class="callout warning">${escape(scanError)}</p>` : '') + totals +
          `<div class="chart-foot">${link('Mở so sánh chi tiết SBOM & Quét lỗ hổng Trước / Sau →', 'before-after', 'text-link')}</div>`, choice())}
        ${card('Hàng đợi kiểm duyệt', `${waiting.length} đề xuất cần xem xét`,
          waiting.slice(0, 5).map(p => rowDetail(escape(p.name), escape(p.reason), btn('Bằng chứng', 'live-evidence', p.id, 'quiet concise'))).join('') ||
          '<p class="empty">Chưa có đề xuất cần xem xét.</p>', link('Recovery →', 'recovery', 'text-link'))}</div>`;
    }

    function beforeAfter() {
      const unavailable = available('SBOM & Quét lỗ hổng: Trước vs Sau', link('+ Phân tích mới', 'new', 'button primary'));
      if (unavailable) return unavailable;
      const {before_after: ba, vex_evidence: vex = [], emission_policy: ep} = row.payload;
      const actionsHead = choice() + (row.config?.inputs?.jar ? link('◰ Cấu trúc JAR', 'jar-explorer') : '') + btn('↓ SBOM trước', 'live-export', 'cyclonedx-before') + btn('↓ SBOM sau', 'live-export', 'cyclonedx') + btn('↓ Xuất đầy đủ', 'live-exports');
      if (!ba || !ba.after?.[target]) {
        return pageHead('SBOM & Quét lỗ hổng: Trước vs Sau', context(), actionsHead) +
          card('Lượt phân tích cũ chưa có dữ liệu đối chiếu Trước / Sau', '',
            `<p class="callout warning">Lượt phân tích này được lưu trước khi bổ sung chế độ quét song song SBOM trước và sau khôi phục. Hãy chạy lại một lượt phân tích mới để xem đủ bảng quét đa scanner Trước / Sau.</p>
            <div class="actions section-gap">${link('+ Phân tích mới', 'new', 'button primary')}${btn(baJsonOpen ? 'Ẩn JSON SBOM' : 'Xem JSON SBOM Trước / Sau', 'live-ba-json-toggle')}</div>`) +
          (baJsonOpen ? renderSbomJsonComparison() : '');
      }

      const before = ba.before;
      const after = ba.after[target];
      const cdiff = after.component_diff || {added_count: 0, updated_count: 0, unchanged_count: 0, removed_count: 0, rows: []};
      const sdiffMap = after.scanner_diff || {};
      const scannerNames = Object.keys(sdiffMap);
      const validScanners = scannerNames.filter(k => sdiffMap[k]?.available && !sdiffMap[k]?.error);
      if (!validScanners.includes(baScanner)) baScanner = validScanners[0] || scannerNames[0] || 'osv';
      const activeDiff = sdiffMap[baScanner] || {};
      const beforeSc = (before.scanners || {})[baScanner] || {};
      const afterSc = (after.scanners || {})[baScanner] || {};

      const beforeSourceLabel = before.source === 'uploaded_sbom'
        ? 'SBOM gốc do người dùng tải lên (chưa khôi phục bytecode, chưa có VEX)'
        : 'Metadata-only JAR (chỉ đọc pom.properties / nested JAR — chưa đọc bytecode, chưa có VEX)';

      const diffByGa = Object.fromEntries((cdiff.rows || []).map(r => [r.ga, r]));
      const vexByCve = {};
      for (const v of vex) {
        if (v.cve) vexByCve[v.cve] = v;
        if (v.osv_id) vexByCve[v.osv_id] = v;
      }

      const summaryRows = scannerNames.map(name => {
        const d = sdiffMap[name] || {};
        if (!d.available || d.error) {
          return [`<strong>${escape(name.toUpperCase())}</strong>`, '—', '—', '—', '—', status(d.error || 'Chưa cài', 'neutral')];
        }
        const afterTotal = d.after_confirmed_count + d.after_in_triage_count;
        const filteredIds = [...new Set([...(d.removed_or_suppressed || []), ...(d.suppressed_by_vex || [])])];
        return [
          `<strong>${escape(name.toUpperCase())}</strong>`,
          status(String(d.before_count), d.before_count ? 'amber' : 'neutral'),
          String(d.after_no_vex_count),
          `<strong>${afterTotal}</strong> ` +
            status(`${d.after_confirmed_count} khẳng định`, d.after_confirmed_count ? 'red' : 'green') +
            (d.after_in_triage_count ? ' ' + status(`${d.after_in_triage_count} triage`, 'amber') : ''),
          formatCvePills(d.newly_detected, 'red', '+'),
          formatCvePills(filteredIds, 'green', '−'),
        ];
      });

      const beforeCompRows = (before.components || []).map(c => [
        `<strong>${escape(c.ga)}</strong>`,
        `<code>${escape(c.version || '—')}</code>`,
        `<code>${escape(c.purl || '—')}</code>`,
      ]);

      const afterCompRows = (after.components || []).map(c => {
        const dr = diffByGa[c.ga];
        let diffBadge = status('Giữ nguyên', 'neutral');
        if (dr?.status === 'added') diffBadge = status('Ẩn / Mới khôi phục', 'green');
        else if (dr?.status === 'updated') {
          const bv = dr.before_versions?.join(', ') || '—';
          diffBadge = status(`Cập nhật (${bv} → ${c.version || '—'})`, 'amber');
        }
        const tags = [];
        if (c.techniques?.includes('binary-analysis')) tags.push(status('Bytecode', ''));
        if (c.techniques?.includes('manifest-analysis')) tags.push(status('Metadata', 'neutral'));
        if (c.has_pedigree) tags.push(status('Pedigree', 'green'));
        return [
          `<strong>${escape(c.ga)}</strong>`,
          `<code>${escape(c.version || '—')}</code>`,
          diffBadge,
          tags.length ? `<div class="cve-list">${tags.join('')}</div>` : '<span class="muted">—</span>',
        ];
      });

      const beforeFindings = (beforeSc.available && !beforeSc.error) ? (beforeSc.findings || []) : [];
      const afterFindings = (afterSc.available && !afterSc.error) ? (afterSc.findings || []) : [];
      const afterNoVexFindings = (afterSc.available && !afterSc.error) ? (afterSc.no_vex_findings || []) : [];
      const afterActiveIds = new Set(afterFindings.map(f => f.cve_id));
      const newIdSet = new Set(activeDiff.newly_detected || []);
      const removedIdSet = new Set(activeDiff.removed_or_suppressed || []);
      const suppressedIdSet = new Set(activeDiff.suppressed_by_vex || []);

      const beforeFindingsSorted = [...beforeFindings].sort((a, b) => {
        const scoreOf = f => {
          if (removedIdSet.has(f.cve_id)) return 0;
          const ve = vexByCve[f.cve_id] || (f.aliases || []).map(x => vexByCve[x]).find(Boolean);
          if (ve && ve.state === 'affected') return 1;
          return 2;
        };
        return scoreOf(a) - scoreOf(b) || a.cve_id.localeCompare(b.cve_id);
      });

      const beforeScanRows = beforeFindingsSorted.map(f => {
        const ve = vexByCve[f.cve_id] || (f.aliases || []).map(x => vexByCve[x]).find(Boolean);
        let outcome = status('Cần rà soát (In-Triage)', 'amber');
        if (removedIdSet.has(f.cve_id)) outcome = status('Cảnh báo giả — đã loại nhờ VEX', 'green');
        else if (ve?.state === 'affected') outcome = status('Xác nhận còn lỗi thật', 'red');
        return [
          `<code>${escape(f.cve_id)}</code>`,
          `<strong>${escape(f.component_ga || '—')}</strong>`,
          `<code>${escape(f.component_version || '—')}</code>`,
          status(f.severity || 'Unknown', sevTone(f.severity)),
          outcome,
        ];
      });

      const afterRowItems = [];
      // Put VEX-suppressed findings at priority 0 so eliminated FPs appear right at the top!
      for (const f of afterNoVexFindings) {
        if (!afterActiveIds.has(f.cve_id) && suppressedIdSet.has(f.cve_id)) {
          const ve = vexByCve[f.cve_id] || (f.aliases || []).map(a => vexByCve[a]).find(Boolean);
          afterRowItems.push({
            priority: 0,
            id: f.cve_id,
            cells: [
              `<code>${escape(f.cve_id)}</code>`,
              `<strong>${escape(f.component_ga || '—')}</strong>`,
              `<code>${escape(f.component_version || '—')}</code>`,
              status(f.severity || 'Unknown', 'neutral'),
              `<div class="cve-list">${status('Đã lọc nhờ VEX (Giảm FP)', 'green')}${ve ? status(vexLabels[ve.state] || ve.state, 'green') : ''}</div>` +
                (ve?.detail ? `<span class="subline">${escape(ve.detail)}</span>` : ''),
            ],
          });
        }
      }
      for (const f of afterFindings) {
        const ve = vexByCve[f.cve_id] || (f.aliases || []).map(a => vexByCve[a]).find(Boolean);
        const badges = [];
        if (newIdSet.has(f.cve_id)) badges.push(status('Mới phát hiện (Cứu FN)', 'red'));
        else badges.push(status('Giữ nguyên', 'neutral'));
        if (f.status === 'in_triage') badges.push(status('In-Triage', 'amber'));
        if (ve) badges.push(status(vexLabels[ve.state] || ve.state, accent[ve.state] || 'neutral'));
        if (ve?.reachability) badges.push(status(ve.reachability, ve.reachability === 'UNREACHABLE_STATIC' ? 'amber' : 'red'));
        const prio = (ve?.state === 'affected' || f.status === 'affected') ? 1 : 2;
        afterRowItems.push({
          priority: prio,
          id: f.cve_id,
          cells: [
            `<code>${escape(f.cve_id)}</code>`,
            `<strong>${escape(f.component_ga || '—')}</strong>`,
            `<code>${escape(f.component_version || '—')}</code>`,
            status(f.severity || 'Unknown', sevTone(f.severity)),
            `<div class="cve-list">${badges.join('')}</div>` +
              (ve?.state === 'affected' && ve?.detail ? `<span class="subline">${escape(ve.detail)}</span>` : ''),
          ],
        });
      }
      const afterScanRows = afterRowItems
        .sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id))
        .map(item => item.cells);

      const scannerTabs = scannerNames.map(s =>
        `<button class="button concise ${s === baScanner ? 'active' : ''}" type="button" data-action="live-ba-scanner" data-value="${escape(s)}">${escape(s.toUpperCase())}</button>`
      ).join('');

      const beforeScanBody = beforeSc.error
        ? `<p class="callout warning">${escape(beforeSc.error)}</p>`
        : beforeScanRows.length
          ? table(['CVE', 'Component', 'Version', 'Mức độ', 'Đối chiếu sau'], beforeScanRows)
          : (activeDiff.newly_detected?.length
            ? `<p class="callout danger"><strong>Bỏ lọt lỗ hổng (False Negative):</strong> ${escape(baScanner.toUpperCase())} báo <strong>0 lỗ hổng</strong> trên SBOM trước khôi phục, nhưng thực tế bỏ sót <strong>${activeDiff.newly_detected.length} CVE</strong> (${escape(activeDiff.newly_detected.join(', '))}) nằm trong thư viện bị ẩn!</p>`
            : '<p class="empty">0 lỗ hổng trên SBOM trước khi khôi phục.</p>');

      const afterScanBanners = [];
      if (activeDiff.newly_detected?.length) {
        afterScanBanners.push(`<p class="callout card-head">Khôi phục thành phần ẩn giúp phát hiện thêm <strong>${activeDiff.newly_detected.length} lỗ hổng</strong> từng bị bỏ sót: <strong>${escape(activeDiff.newly_detected.join(', '))}</strong>.</p>`);
      }
      if (activeDiff.removed_or_suppressed?.length) {
        afterScanBanners.push(`<p class="callout success card-head">Đã loại <strong>${activeDiff.removed_or_suppressed.length} cảnh báo giả</strong> nhờ bằng chứng Method-VEX / khôi phục: <strong>${escape(activeDiff.removed_or_suppressed.join(', '))}</strong>.</p>`);
      }
      const afterScanBanner = afterScanBanners.join('');

      const afterScanBody = afterSc.error
        ? `<p class="callout warning">${escape(afterSc.error)}</p>`
        : afterScanBanner + (afterScanRows.length
          ? table(['CVE', 'Component', 'Version', 'Mức độ', 'Trạng thái & Method-VEX'], afterScanRows)
          : '<p class="empty">0 lỗ hổng khẳng định sau khi khôi phục + VEX.</p>');

      const activeAfterTotal = (activeDiff.available && !activeDiff.error)
        ? (activeDiff.after_confirmed_count + activeDiff.after_in_triage_count)
        : '—';
      const activeFilteredCount = (activeDiff.available && !activeDiff.error)
        ? new Set([...(activeDiff.removed_or_suppressed || []), ...(activeDiff.suppressed_by_vex || [])]).size
        : 0;

      return pageHead('SBOM & Quét lỗ hổng: Trước vs Sau', context(), actionsHead) +
        `<div class="grid metrics">
          ${metric('▤', 'Component Trước → Sau', `${before.component_count} → ${after.component_count}`, `+${cdiff.added_count} ẩn/mới · ${cdiff.updated_count} cập nhật`, cdiff.added_count ? 'green' : '')}
          ${metric('⇤', `CVE TRƯỚC (${baScanner.toUpperCase()})`, activeDiff.available && !activeDiff.error ? activeDiff.before_count : '—', 'Quét trực tiếp SBOM trước khôi phục', 'amber')}
          ${metric('⇥', `CVE SAU (${baScanner.toUpperCase()} + VEX)`, activeAfterTotal, `${activeDiff.after_confirmed_count ?? 0} khẳng định · ${activeDiff.after_in_triage_count ?? 0} in-triage · ${activeDiff.suppressed_by_vex?.length ?? 0} lọc VEX`, activeDiff.after_confirmed_count ? 'red' : 'green')}
          ${metric('⇄', `Chênh lệch (${baScanner.toUpperCase()})`, activeDiff.available && !activeDiff.error ? `+${activeDiff.newly_detected.length} / −${activeFilteredCount}` : '—', 'CVE mới (cứu FN) / Đã lọc VEX (giảm FP)', 'green')}
        </div>` +
        `<div class="section-gap">${card('Tổng hợp quét lỗ hổng đa Scanner (Trước vs Sau khôi phục)',
          'Cùng bộ scanner thực tế (OSV-Scanner / Trivy / Grype) chạy trực tiếp trên SBOM trước và sau khi khôi phục + VEX',
          summaryRows.length ? table(['Scanner', 'Trước khôi phục', 'Sau khôi phục (chưa VEX)', 'Sau khôi phục (+ VEX)', 'Mới phát hiện (Cứu FN)', 'Đã lọc / loại (Giảm FP)'], summaryRows) : '<p class="empty">Chưa có scanner nào được cấu hình.</p>')}</div>` +
        `<div class="compare-grid section-gap">
          <div class="compare-pane before">${card(`SBOM TRƯỚC khi khôi phục (${before.component_count} component)`, beforeSourceLabel,
            beforeCompRows.length
              ? table(['Component (GA)', 'Version', 'PURL'], beforeCompRows)
              : '<p class="callout warning">Không đọc được tọa độ Maven nào từ metadata JAR trước khôi phục (thiếu <code>pom.properties</code> hoặc thư viện bị đóng gói gộp/ẩn).</p>',
            btn('↓ .before.cdx.json', 'live-export', 'cyclonedx-before', 'quiet concise'))}</div>
          <div class="compare-pane after">${card(`SBOM SAU khi khôi phục (${after.component_count} component)`, `CycloneDX ${escape(after.spec_version)} · ${after.vex_count} bằng chứng Method-VEX`,
            afterCompRows.length
              ? table(['Component (GA)', 'Version', 'So với trước', 'Bằng chứng'], afterCompRows)
              : '<p class="empty">Chưa có component nào trong phiên bản đang xem.</p>',
            btn('↓ .cdx.json', 'live-export', 'cyclonedx', 'quiet concise'))}</div>
        </div>` +
        `<div class="section-gap"><div class="card-head"><div><h2>Chi tiết kết quả quét lỗ hổng: Trước vs Sau</h2><p class="muted">Chọn scanner để đối chiếu từng CVE phát hiện trên SBOM trước và sau khi khôi phục</p></div><div class="tab-bar" style="margin-bottom:0">${scannerTabs}</div></div>
        <div class="compare-grid">
          <div class="compare-pane before">${card(`Quét lỗ hổng TRƯỚC khôi phục · ${baScanner.toUpperCase()}`, `${beforeFindings.length} phát hiện từ SBOM trước khôi phục`, beforeScanBody)}</div>
          <div class="compare-pane after">${card(`Quét lỗ hổng SAU khôi phục (+ VEX) · ${baScanner.toUpperCase()}`, `${activeDiff.after_confirmed_count ?? afterFindings.length} khẳng định · ${activeDiff.after_in_triage_count ?? 0} in-triage · ${activeDiff.suppressed_by_vex?.length ?? 0} đã lọc VEX`, afterScanBody)}</div>
        </div></div>` +
        `<div class="section-gap">${card('Nội dung file SBOM CycloneDX JSON (Trước vs Sau)',
          'Xem trực tiếp file CycloneDX JSON gốc và CycloneDX 1.6 + VEX sau khôi phục',
          baJsonOpen ? renderSbomJsonComparison() : '<p class="empty">Bấm nút bên phải để tải và đối chiếu trực tiếp nội dung JSON của SBOM trước và sau khi khôi phục.</p>',
          btn(baJsonOpen ? 'Ẩn JSON' : 'Xem JSON Trước / Sau', 'live-ba-json-toggle', '', baJsonOpen ? '' : 'primary'))}</div>`;
    }

    function renderSbomJsonComparison() {
      const key = `${row.id}:${row.revision}:${target}`;
      const diff = sbomDiffCache[key];
      if (!diff) return '<p class="empty">Đang tải nội dung SBOM JSON…</p>';
      const beforeText = JSON.stringify(diff.before_sbom, null, 2);
      const docTabs = [
        ['sbom', 'SBOM sau (CycloneDX 1.6)', diff.after_sbom ? JSON.stringify(diff.after_sbom, null, 2) : ''],
        ['cyclonedx_vex', 'CycloneDX VEX', diff.cyclonedx_vex ? JSON.stringify(diff.cyclonedx_vex, null, 2) : '// Không có CycloneDX VEX rời cho chính sách hoặc artifact này.'],
        ['openvex', 'OpenVEX', diff.openvex ? JSON.stringify(diff.openvex, null, 2) : '// Không có OpenVEX cho chính sách hoặc artifact này.'],
        ['osv_toml', 'OSV TOML', diff.osv_toml || '# Không có quy tắc lọc OSV-Scanner TOML cho artifact này.'],
      ];
      const currentTab = docTabs.find(([id]) => id === baAfterDocTab) || docTabs[0];
      const tabButtons = docTabs.map(([id, label]) =>
        `<button class="button concise ${id === currentTab[0] ? 'active' : ''}" type="button" data-action="live-ba-doc-tab" data-value="${id}">${escape(label)}</button>`
      ).join('');
      return `<div class="compare-grid">
        <div class="compare-pane before">
          <div class="card-head"><div><h3>SBOM TRƯỚC khôi phục (${escape(diff.before_source === 'uploaded_sbom' ? 'Tệp tải lên' : 'Metadata JAR')})</h3></div>
          <div class="actions">${btn('Sao chép', 'live-ba-copy', 'before', 'quiet concise')}${btn('↓ Tải', 'live-export', 'cyclonedx-before', 'quiet concise')}</div></div>
          <pre class="code-box">${escape(beforeText)}</pre>
        </div>
        <div class="compare-pane after">
          <div class="card-head"><div class="sub-tabs" style="margin-bottom:0">${tabButtons}</div>
          <div class="actions">${btn('Sao chép', 'live-ba-copy', 'after', 'quiet concise')}${btn('↓ Tải', 'live-export', currentTab[0] === 'sbom' ? 'cyclonedx' : currentTab[0] === 'cyclonedx_vex' ? 'cyclonedx-vex' : currentTab[0] === 'openvex' ? 'openvex' : 'osv-toml', 'quiet concise')}</div></div>
          <pre class="code-box">${escape(currentTab[2])}</pre>
        </div>
      </div>`;
    }

    function renderJarEntryPanel(tree, entry) {
      const s = tree.summary || {};
      if (!jarSelectedPath) {
        const quickLinks = [];
        if (s.manifest_path) quickLinks.push(btn('META-INF/MANIFEST.MF', 'live-jar-select', s.manifest_path, 'concise'));
        for (const p of (s.pom_properties || []).slice(0, 6)) {
          quickLinks.push(btn(p.replace('META-INF/maven/', ''), 'live-jar-select', p, 'concise'));
        }
        const relocRows = (s.relocated_prefixes || []).map(r => [
          `<code>${escape(r.prefix)}/</code>`,
          status(`${r.class_count} class`, 'amber'),
          btn('Mở nhánh', 'live-jar-jump', r.prefix, 'quiet concise'),
        ]);
        const pkgRows = (s.top_packages || []).map(r => [
          `<code>${escape(r.prefix)}/</code>`,
          String(r.class_count),
          btn('Lọc', 'live-jar-jump', r.prefix, 'quiet concise'),
        ]);
        return `<div class="stack">
          ${quickLinks.length ? `<div><h3>Mở nhanh tệp metadata</h3><div class="chip-bar section-gap">${quickLinks.join('')}</div></div>` : ''}
          ${s.manifest_preview ? `<div><h3>Nội dung META-INF/MANIFEST.MF</h3><pre class="code-box" style="max-height:170px;margin-top:6px">${escape(s.manifest_preview)}</pre></div>` : ''}
          ${relocRows.length ? `<div><h3>Nhánh package nghi bị đổi tên (Relocated / Shaded)</h3>${table(['Đường dẫn tiền tố', 'Số .class', ''], relocRows)}</div>` : ''}
          ${pkgRows.length ? `<div><h3>Các package .class chính</h3>${table(['Package', 'Số .class', ''], pkgRows)}</div>` : ''}
        </div>`;
      }

      if (!entry || entry.loading) return `<p class="empty">Đang đọc <code>${escape(jarSelectedPath)}</code>…</p>`;
      if (entry.error) return `<p class="callout warning">${escape(entry.error)}</p>`;

      if (entry.kind === 'text') {
        return `<div class="stack">
          <div class="card-head" style="margin-bottom:0"><div><code>${escape(entry.path)}</code><span class="subline">${formatBytes(entry.size)}${entry.truncated ? ' · Cắt hiển thị ở 128 KB' : ''}</span></div>
          ${btn('Về tóm tắt', 'live-jar-select', '', 'quiet concise')}</div>
          <pre class="code-box">${escape(entry.content || '(tệp trống)')}</pre>
        </div>`;
      }

      if (entry.kind === 'class') {
        const ci = entry.class_info;
        const mRows = (ci.methods || []).map(m => [
          `<strong>${escape(m.name)}</strong>${m.synthetic ? ' ' + status('synthetic', 'neutral') : ''}`,
          `<code>${escape(m.desc)}</code>`,
          `<code>${escape(m.norm_hash || '—')}</code>`,
          `<code>${escape(m.raw_hash || '—')}</code>`,
          String(m.calls_count || 0),
        ]);
        return `<div class="stack">
          <div class="card-head" style="margin-bottom:0"><div><code>${escape(entry.path)}</code><span class="subline">Giải mã bytecode thuần Python · ${formatBytes(entry.size)}</span></div>
          ${btn('Về tóm tắt', 'live-jar-select', '', 'quiet concise')}</div>
          <dl class="dl">
            <dt>Internal Name</dt><dd><code>${escape(ci.internal_name)}</code>${RELOC_RE.test(ci.internal_name) ? ' ' + status('Relocated', 'amber') : ''}</dd>
            <dt>Phiên bản JDK</dt><dd>${status(ci.java_version, 'neutral')}</dd>
            <dt>Superclass</dt><dd><code>${escape(ci.super_name || 'java/lang/Object')}</code></dd>
            <dt>Interfaces</dt><dd>${ci.interfaces?.length ? ci.interfaces.map(i => `<code>${escape(i)}</code>`).join(', ') : '—'}${ci.is_serializable ? ' ' + status('Serializable', 'amber') : ''}</dd>
            <dt>Norm Class Hash</dt><dd><code>${escape(ci.norm_class_hash)}</code> (bất biến đổi package)</dd>
          </dl>
          <div><h3>Danh sách Method (${ci.methods_total})</h3>
          ${mRows.length ? table(['Method', 'Descriptor chuẩn hóa', 'Norm Hash', 'Raw Hash', 'Calls'], mRows) : '<p class="empty">Class không có method.</p>'}</div>
        </div>`;
      }

      if (entry.kind === 'nested_jar') {
        const poms = (entry.pom_properties || []).map(p =>
          `<div><strong>${escape(p.path)}</strong><pre class="code-box" style="max-height:130px;margin-top:4px">${escape(p.content)}</pre></div>`
        ).join('');
        return `<div class="stack">
          <div class="card-head" style="margin-bottom:0"><div><code>${escape(entry.path)}</code><span class="subline">Nested JAR · ${formatBytes(entry.size)} · ${entry.inner_file_count} tệp (${entry.inner_class_count} .class)</span></div>
          ${btn('Về tóm tắt', 'live-jar-select', '', 'quiet concise')}</div>
          ${poms || '<p class="callout warning">Nested JAR này không có <code>pom.properties</code>.</p>'}
          <div><h3>Danh sách tệp bên trong (tối đa 200)</h3>
          ${table(['Đường dẫn', 'Dung lượng'], (entry.entries_preview || []).map(([p, sz]) => [`<code>${escape(p)}</code>`, formatBytes(sz)]))}</div>
        </div>`;
      }

      return `<div class="stack">
        <div class="card-head" style="margin-bottom:0"><div><code>${escape(entry.path)}</code><span class="subline">Tệp nhị phân · ${formatBytes(entry.size)}</span></div>
        ${btn('Về tóm tắt', 'live-jar-select', '', 'quiet concise')}</div>
        <pre class="code-box">${escape(entry.hex_preview || '')}</pre>
      </div>`;
    }

    function jarExplorer() {
      if (!row) {
        return pageHead('Cấu trúc thư mục JAR', context(), link('+ Phân tích mới', 'new', 'button primary')) +
          card('Chưa chọn lượt phân tích', '', '<p class="empty">Tải lên một file JAR trong mục Phân tích mới để duyệt cây thư mục và kiểm tra metadata / bytecode.</p>');
      }
      if (!row.config?.inputs?.jar) {
        return pageHead('Cấu trúc thư mục JAR', context(), link('+ Phân tích mới', 'new', 'button primary')) +
          card('Lượt phân tích không có tệp JAR', '', '<p class="empty">Lượt phân tích này đang ở chế độ SBOM-only. Hãy tạo lượt phân tích có đính kèm tệp <code>.jar</code> để duyệt cấu trúc thư mục.</p>');
      }
      const cached = jarTreeCache[row.id];
      if (!cached) {
        loadJarTree(row.id).then(() => { if (route() === 'jar-explorer') render(); });
      }
      if (!cached || cached.loading) {
        return pageHead('Cấu trúc thư mục JAR', context()) + card('Đang đọc cấu trúc file JAR…', escape(row.config.inputs.jar.name), '<p class="empty">Đang liệt kê thư mục, metadata và đường dẫn package bên trong JAR.</p>');
      }
      if (cached.error) {
        return pageHead('Cấu trúc thư mục JAR', context()) + card('Không đọc được JAR', '', `<p class="callout warning">${escape(cached.error)}</p>`);
      }

      const {tree, trie} = cached;
      const s = tree.summary || {};
      const entry = jarSelectedPath ? jarEntryCache[`${row.id}:${jarSelectedPath}`] : null;
      if (jarSelectedPath && !entry) {
        loadJarEntry(row.id, jarSelectedPath).then(() => { if (route() === 'jar-explorer') render(); });
      }

      const banner = s.pom_properties.length === 0 && s.relocated_prefixes.length > 0
        ? `<p class="callout danger section-gap"><strong>Đặc trưng Shaded / Relocated JAR:</strong> Không có tệp <code>META-INF/maven/.../pom.properties</code> nào (<strong>0 tệp</strong>), trong khi phát hiện <strong>${s.relocated_prefixes.length} nhánh package bị đổi tên</strong> (vd <code>${escape(s.relocated_prefixes[0].prefix)}/</code> chứa ${s.relocated_prefixes[0].class_count} class). Đây là nguyên nhân khiến các công cụ chỉ đọc metadata như Syft bỏ sót thư viện ẩn.</p>`
        : s.pom_properties.length === 0
          ? `<p class="callout warning section-gap"><strong>Thiếu metadata Maven:</strong> File JAR này có <strong>0 tệp <code>pom.properties</code></strong> trong <code>META-INF/maven/</code>.</p>`
          : `<p class="callout success section-gap">Tìm thấy <strong>${s.pom_properties.length} tệp <code>pom.properties</code></strong> trong <code>META-INF/maven/</code>${s.relocated_prefixes.length ? ` và <strong>${s.relocated_prefixes.length} nhánh package có dấu hiệu relocate/shaded</strong>` : ''}. Bấm trực tiếp vào tệp trong cây để đọc nội dung.</p>`;

      const chips = [
        ['all', `Tất cả (${s.total_files})`],
        ['meta', `META-INF (${s.meta_inf_count})`],
        ['reloc', `Relocated (${s.relocated_prefixes.reduce((a, b) => a + b.class_count, 0)})`],
        ['class', `.class (${s.class_count})`],
        ['nested', `Nested JAR (${s.nested_jar_count})`],
      ].map(([id, label]) =>
        `<button class="button concise ${jarFilter === id ? 'active' : ''}" type="button" data-action="live-jar-filter" data-value="${id}">${escape(label)}</button>`
      ).join('');

      return pageHead('Cấu trúc thư mục JAR', `${context()} · ${escape(tree.filename)} (${formatBytes(tree.size)})`,
        link('⇄ Xem Trước / Sau', 'before-after') + btn('↓ Xuất SBOM / VEX', 'live-exports')) +
        `<div class="grid metrics">
          ${metric('▤', 'Tổng số tệp trong JAR', s.total_files, `Giải nén: ${formatBytes(s.total_uncompressed_size)}`)}
          ${metric('☷', 'Tệp pom.properties', s.pom_properties.length, s.pom_properties.length ? 'Metadata Maven gốc' : 'Không có metadata Maven', s.pom_properties.length ? 'green' : 'red')}
          ${metric('☕', 'Tệp bytecode .class', s.class_count, s.relocated_prefixes.length ? `${s.relocated_prefixes.length} nhánh relocated` : `${s.top_packages.length} package chính`, s.relocated_prefixes.length ? 'amber' : 'green')}
          ${metric('📦', 'JAR lồng (Nested JAR)', s.nested_jar_count, s.nested_jar_count ? 'BOOT-INF/lib hoặc WEB-INF/lib' : 'Không có JAR lồng')}
        </div>` +
        banner +
        `<div class="explorer-grid section-gap">
          ${card('Cây thư mục file JAR', 'Bấm thư mục để mở/đóng (tự gom các thư mục rỗng 1 nhánh); bấm tệp để đọc nội dung / giải mã .class',
            `<div class="chip-bar">${chips}</div>
            <div class="toolbar card-head"><input type="search" name="jar-tree-search" value="${escape(jarSearch)}" placeholder="Tìm tệp / class / package (vd: http2, MANIFEST, pom.properties)..." style="flex:1">
            ${btn('Mở cấp 1', 'live-jar-expand-top', '', 'quiet concise')}${btn('Thu gọn', 'live-jar-collapse', '', 'quiet concise')}</div>
            <div id="jar-tree-list" class="tree-box">${renderJarTreeList(tree, jarExpanded, jarSelectedPath, {filter: jarFilter, query: jarSearch, trie})}</div>`)}
          ${card(jarSelectedPath ? 'Chi tiết tệp đang chọn' : 'Điểm nổi bật & Metadata trong JAR',
            jarSelectedPath ? escape(jarSelectedPath) : 'Bấm bất kỳ tệp nào ở cây bên trái để đọc nội dung hoặc giải mã bytecode .class',
            `<div id="jar-entry-viewer">${renderJarEntryPanel(tree, entry)}</div>`)}
        </div>`;
    }

    function renderUploadJarPreview() {
      const box = document.querySelector('#jar-upload-preview');
      if (!box) return;
      if (!jarUploadPreview) {
        box.innerHTML = '';
        return;
      }
      if (jarUploadPreview.loading) {
        box.innerHTML = card('Đang đọc cấu trúc tệp JAR vừa chọn…', escape(jarUploadPreview.name || ''), '<p class="empty">Đang quét nhanh cây thư mục (không cần giải nén ra đĩa).</p>');
        return;
      }
      if (jarUploadPreview.error) {
        box.innerHTML = card('Không đọc trước được JAR', '', `<p class="callout warning">${escape(jarUploadPreview.error)}</p>`);
        return;
      }
      const {tree, trie, expanded, selectedMeta} = jarUploadPreview;
      const s = tree.summary || {};
      const metaPreviewPath = selectedMeta || (s.pom_properties[0] || s.manifest_path || '');
      const metaPreviewText = metaPreviewPath === s.manifest_path
        ? s.manifest_preview
        : (s.pom_properties_contents?.[metaPreviewPath] || '');
      const pomAlert = s.pom_properties.length === 0
        ? `<p class="callout warning"><strong>0 tệp <code>pom.properties</code></strong>${s.relocated_prefixes.length ? ` · Phát hiện nhánh relocate <code>${escape(s.relocated_prefixes[0].prefix)}/</code> (${s.relocated_prefixes[0].class_count} class)` : ''}</p>`
        : `<p class="callout success">Có <strong>${s.pom_properties.length} tệp <code>pom.properties</code></strong> (${s.pom_properties.slice(0, 3).map(p => `<code>${escape(p)}</code>`).join(', ')})</p>`;
      box.innerHTML = card(
        `Xem trước cấu trúc JAR: ${escape(tree.filename)}`,
        `${formatBytes(tree.size)} · ${s.total_files} tệp (${s.class_count} .class, ${s.meta_inf_count} META-INF, ${s.nested_jar_count} nested JAR)`,
        `${pomAlert}
        <div class="compare-grid section-gap">
          <div><h3>Cây thư mục</h3><div class="tree-box compact" style="margin-top:6px">${renderJarTreeList(tree, expanded, metaPreviewPath, {trie, toggleAction: 'live-preview-toggle', selectAction: 'live-preview-select'})}</div></div>
          <div><h3>${escape(metaPreviewPath || 'Metadata xem nhanh')}</h3>
            ${metaPreviewText ? `<pre class="code-box" style="max-height:300px;margin-top:6px">${escape(metaPreviewText)}</pre>` : '<p class="empty">Bấm <strong>Phân tích tệp</strong> rồi mở tab <strong>◰ Cấu trúc JAR</strong> để đọc chi tiết và giải mã mọi file <code>.class</code>.</p>'}
          </div>
        </div>`
      );
    }

    async function previewUploadJar(file) {
      if (!file) {
        jarUploadPreview = null;
        renderUploadJarPreview();
        return;
      }
      jarUploadPreview = {loading: true, name: file.name};
      renderUploadJarPreview();
      try {
        const fd = new FormData();
        fd.append('jar', file);
        const tree = await post('/inspect-jar-tree', fd);
        jarUploadPreview = {
          loading: false,
          tree,
          trie: buildJarTrie(tree.entries),
          expanded: new Set(['META-INF']),
          selectedMeta: tree.summary?.pom_properties?.[0] || tree.summary?.manifest_path || '',
        };
      } catch (err) {
        jarUploadPreview = {loading: false, error: err.message};
      }
      renderUploadJarPreview();
    }

    function projects() {
      return pageHead('Projects', 'Quản lý project và release trong workspace.', btn('+ Project', 'live-project', '', 'primary')) +
        `<div class="stack">${workspace.projects.length ? workspace.projects.map(p => {
          const releases = workspace.releases.filter(r => r.project === p.id);
          const rows = releases.map(r => {
            const last = workspace.analyses.find(a => a.release === r.id);
            return [escape(r.name), last ? status(stages[last.status], last.status === 'complete' ? 'green' : 'neutral') : '—',
              `<div class="actions">` +
              (last ? btn('Tổng quan', 'live-open', last.id, 'quiet concise') : '') +
              (last?.status === 'complete' ? btn('⇄ Trước / Sau', 'live-open-ba', last.id, 'concise') + btn('◰ Cấu trúc JAR', 'live-open-jar', last.id, 'quiet concise') : '') +
              btn('+ Phân tích', 'live-new-for', r.id, 'quiet concise') + `</div>`];
          });
          return card(escape(p.name), `${releases.length} release`, rows.length ? table(['Release','Trạng thái',''], rows) :
            '<p class="empty">Chưa có release.</p>', btn('+ Release', 'live-release', p.id));
        }).join('') : card('Workspace trống', '', '<p class="empty">Tạo project để bắt đầu.</p>')}</div>`;
    }

    function newAnalysis() {
      if (!workspace.projects.length) {
        return pageHead('Phân tích mới', 'Tạo project và release để lưu kết quả.') +
          card('Bắt đầu phân tích', '', `<div class="actions">${btn('+ Project', 'live-project', '', 'primary')}${btn('Tải bộ mẫu CycloneDX', 'live-sample')}</div>`);
      }
      const options = workspace.releases.map(r => [r.id, workspace.projects.find(p => p.id === r.project)?.name + ' · ' + r.name]);
      const sc = config.scanners || {osv: true, trivy: false, grype: false};
      const defaultScanners = ['osv', 'trivy', 'grype'].filter(id => sc[id]).join(',') || 'osv';
      return pageHead('Phân tích mới', 'Tải CycloneDX JSON hoặc Java JAR vào workspace cục bộ.') +
        `<form data-form-live="analysis" class="stack">
        ${card('Release', '', `<label class="field"><span class="field-label">Project và release</span>${select('release', options, selectedRelease || row?.release)}</label>`,
          link('Quản lý release', 'projects', 'text-link'))}
        ${card('Đầu vào', '', `<fieldset><legend>Chế độ phân tích</legend><div class="choice-grid">${Object.entries(modes).map(([id,[label, detail]]) =>
          `<label class="choice"><input type="radio" name="mode" value="${id}" ${id === 'artifact-only' ? 'checked' : ''}><span><strong>${label}</strong><small>${detail}</small></span></label>`).join('')}</div></fieldset>
          <div class="form-grid section-gap"><label class="field" data-file="sbom"><span class="field-label">SBOM CycloneDX</span><input type="file" name="sbom" accept=".json"></label>
          <label class="field" data-file="jar"><span class="field-label">Java artifact</span><input type="file" name="jar" accept=".jar"></label></div>`, btn('Tải bộ mẫu CycloneDX', 'live-sample'))}
        <div id="jar-upload-preview"></div>
        <input type="hidden" name="workflow" value="recover">
        <input type="hidden" name="engine" value="norm">
        <input type="hidden" name="policy" value="auto">
        <input type="hidden" name="emission_policy" value="P4_representative_vex">
        <input type="hidden" name="scanners" value="${escape(defaultScanners)}">
        <input type="hidden" name="registry" value="true">
        <p class="callout warning" data-error role="alert" hidden></p>
        ${options.length ? '<div><button class="button primary">Phân tích tệp</button></div>' : '<div class="callout">Tạo ít nhất một release trước khi phân tích.</div>'}</form>`;
    }

    function audit() {
      const unavailable = available('Kiểm định SBOM');
      if (unavailable) return unavailable;
      const audit = row.payload.audit;
      const items = row.payload.baseline ? audit.components : row.payload.variants[target].components;
      const names = Object.fromEntries(items.map(c => [c.id, c.name]));
      return pageHead('Kiểm định SBOM', context(), btn('↓ Xuất kiểm định', 'live-export', 'audit')) +
        `<div class="grid metrics">${metric('▤','Component',items.length,'Từng mục đã kiểm định')}
        ${metric('✓','Đủ tọa độ Maven',countReady(items),'Định danh và phiên bản nhất quán','green')}
        ${metric('◌','Thiếu version',items.filter(c => !c.version).length,'Trường version','amber')}
        ${metric('◇','Thiếu PURL',items.filter(c => !c.purl).length,'Định danh package','red')}</div>` +
        card('Vấn đề cần kiểm tra', '', filterable(['Loại', 'Component', 'Chi tiết', 'Vị trí'],
          audit.issues.map(i => [escape(issues[i.code] || i.code), escape(names[i.component] || '—'), escape(i.detail), escape(i.path || '—')]),
          'Không có vấn đề được ghi nhận.'));
    }

    function filterable(headers, rows, empty) {
      return rows.length ? `<div data-live-filter><div class="toolbar card-head">${search('live-search', 'Tìm trong kết quả')}</div>${table(headers, rows)}
        <p class="empty" data-no-match hidden>Không có mục phù hợp.</p></div>` : `<p class="empty">${escape(empty)}</p>`;
    }

    function recovery() {
      const unavailable = available('Khôi phục SBOM');
      if (unavailable) return unavailable;
      const {proposals, runtime, outer_identity: outer, vex_evidence: vex = []} = row.payload;
      const rows = proposals.map(p => [
        `<strong>${escape(p.name)}</strong><span class="subline">${escape(p.key || '')} · ${escape(p.reason)}</span>`,
        escape(p.previous || '—'),
        p.default ? escape(p.default.version) : status(`${p.candidates.length} ứng viên`, 'amber'),
        status(eqLabels[p.advisory_equivalence] || p.advisory_equivalence || '—', accent[p.advisory_equivalence] || 'neutral'),
        status(row.decisions[p.id]?.action || 'Đang chờ', row.decisions[p.id]?.action === 'accept' ? 'green' : 'neutral'),
        btn('Mở đề xuất', 'live-evidence', p.id, 'concise'),
      ]);
      const vexSorted = [...vex].sort((a, b) => {
        const rank = s => s === 'resolved_with_pedigree' || s === 'not_affected' ? 0 : s === 'affected' ? 1 : 2;
        return rank(a.state) - rank(b.state) || (a.cve || '').localeCompare(b.cve || '');
      });
      const vexRows = vexSorted.map(v => [
        `<strong>${escape(v.cve)}</strong><span class="subline">${escape(v.osv_id)}</span>`,
        `<code>${escape(v.ga)}</code>`,
        status(vexLabels[v.state] || v.state, accent[v.state] || 'neutral'),
        status(v.reachability || '—', v.reachability === 'UNREACHABLE_STATIC' ? 'amber' : (v.reachability ? 'red' : 'neutral')),
        (v.vuln_votes || v.fixed_votes || v.weak_vuln_votes)
          ? `${v.vuln_votes} khớp lỗi / ${v.fixed_votes} khớp vá` + (v.weak_vuln_votes ? ` (+${v.weak_vuln_votes} thiếu hook)` : '')
          : '—',
      ]);
      return pageHead('Khôi phục SBOM', context(), btn('↓ Xuất SBOM / VEX', 'live-exports')) +
        (outer ? `<div class="section-gap">${outerCard(outer)}</div>` : '') +
        `<div class="section-gap">${card('Đề xuất khôi phục',
          '',
          filterable(['Component','Ban đầu','Đề xuất','Trạng thái phiên bản','Quyết định',''], rows,'Chưa có đề xuất.'))}</div>` +
        `<div class="section-gap">${card('Bằng chứng lỗ hổng mức Method & Reachability (Nguồn sinh VEX)',
          'Đối chiếu thân method bytecode (chuẩn hóa) kèm đồ thị gọi hàm tĩnh',
          vexRows.length ? table(['CVE','Thư viện','Trạng thái VEX','Reachability','Đối chiếu hàm'], vexRows) : '<p class="empty">Chưa có chữ ký method khớp với các thành phần trong JAR này.</p>')}</div>` +
        `<div class="section-gap">${card('Lịch sử kiểm duyệt', '', reviewEvents())}</div>`;
    }

    function reviewEvents() {
      return row?.events?.length ? table(['Thời điểm','Component','Thao tác','Ghi chú'], row.events.slice().reverse().map(e => [
        formatTime(e.at), escape(row.payload.proposals.find(p => p.id === e.id)?.name), escape(e.action),
        escape(e.decision?.note || '—'),
      ])) : '<p class="empty">Chưa có quyết định.</p>';
    }

    function evidence(id) {
      const p = row.payload.proposals.find(p => p.id === id);
      const decision = row.decisions[id];
      const matrix = row.payload.impact[target].candidates.filter(c => c.proposal === id);
      showDialog(p.name, `<p class="callout">${escape(p.reason)} · Trạng thái phiên bản: <strong>${escape(eqLabels[p.advisory_equivalence] || p.advisory_equivalence || '—')}</strong></p>
        ${table(['Ứng viên','Tin cậy','Bằng chứng'], p.candidates.map(c => [
          `<code>${escape(c.purl)}</code>`, status(c.confidence === 'high' ? 'Cao' : 'Trung bình', c.confidence === 'high' ? 'green' : 'amber'),
          c.evidence.map(e => `<strong>${escape(e.kind)}</strong><span class="subline">${escape(e.detail)}${e.source ? ' · ' + escape(e.source) : ''}</span>`).join(''),
        ]))}
        ${matrix.length ? table(['Advisory','Đối chiếu ứng viên','Kết luận'], matrix.map(m => [
          escape(m.advisory.id), m.matrix.map(s => `<span class="subline">${escape(s.coordinate)} · ${s.affected === null ? 'Chưa quét' : s.affected ? 'Ảnh hưởng' : 'Không khớp'}</span>`).join(''),
          status(m.status, accent[m.status]),
        ])) : ''}
        <form data-form-live="review" data-id="${p.id}" class="form-row">
          <div class="form-grid"><label class="field"><span class="field-label">Ứng viên</span>
          ${select('candidate', [['', 'Chọn ứng viên'], ...p.candidates.map((c, i) => [String(i), c.purl])], p.default ? String(p.candidates.findIndex(c => c.purl === p.default.purl)) : '')}</label>
          <label class="field"><span class="field-label">Version khi Edit</span><input name="version" maxlength="200" value="${escape(decision?.candidate?.version || p.default?.version || '')}"></label></div>
          <label class="field"><span class="field-label">Ghi chú</span><textarea name="note" maxlength="2000" rows="2">${escape(decision?.note || '')}</textarea></label>
          <label class="field"><span class="field-label">Bằng chứng bổ sung</span><input name="evidence" maxlength="1200" value="${escape(decision?.evidence || '')}"></label>
          <p class="callout warning" data-error role="alert" hidden></p>
          <div class="actions"><button class="button primary" value="accept">Accept</button><button class="button" value="edit">Edit</button>
          <button class="button" value="defer">Defer</button><button class="button danger" value="reject">Reject</button>
          ${decision ? '<button class="button" value="undo">Hoàn tác</button>' : ''}</div>
        </form>`);
    }

    function vulnerabilities() {
      const unavailable = available('Tác động lỗ hổng');
      if (unavailable) return unavailable;
      const {impact, scan_error: error, multi_scanner: msAll = {}, vex_evidence: vex = [], emission_policy: ep, before_after: ba} = row.payload;
      const details = impact[target];
      const ms = msAll[target] || {};
      const baAfter = ba?.after?.[target];
      const sdiffMap = baAfter?.scanner_diff || {};
      const msRows = Object.entries(ms).map(([name, info]) => {
        const sd = sdiffMap[name];
        if (!info.available || info.error) {
          return [`<strong>${escape(name.toUpperCase())}</strong>`, '—', '—', '—', '—', '—', '—', status(info.error || 'Chưa cài', 'neutral')];
        }
        return [
          `<strong>${escape(name.toUpperCase())}</strong>`,
          `<code>${escape(info.vex_mechanism)}</code>`,
          sd && sd.available && !sd.error ? status(String(sd.before_count), sd.before_count ? 'amber' : 'neutral') : '—',
          String(info.no_vex_count),
          status(String(info.with_vex_confirmed), info.with_vex_confirmed ? 'red' : 'green'),
          status(String(info.with_vex_in_triage), info.with_vex_in_triage ? 'amber' : 'neutral'),
          sd?.newly_detected?.length ? formatCvePills(sd.newly_detected, 'red', '+') : '—',
          info.suppressed_by_vex?.length ? formatCvePills(info.suppressed_by_vex, 'green', '−') : '—',
        ];
      });

      const vexByCve = Object.fromEntries(vex.map(v => [v.cve, v]));
      const sortedItems = [...details.findings, ...details.candidates].sort((a, b) => {
        const rankOf = item => {
          const ve = item.advisory ? vexByCve[item.advisory.id] : null;
          if (ve && (ve.state === 'resolved_with_pedigree' || ve.state === 'not_affected')) return 0;
          if (ve && ve.state === 'affected') return 1;
          return item.advisory ? 2 : 3;
        };
        return rankOf(a) - rankOf(b) || (a.advisory?.id || '').localeCompare(b.advisory?.id || '');
      });
      const rows = sortedItems.map(item => {
        const ve = item.advisory ? vexByCve[item.advisory.id] : null;
        return [
          item.advisory ? `<strong>${escape(item.advisory.id)}</strong><span class="subline">${escape(item.advisory.title)}</span>` : '—',
          escape(item.name),
          item.advisory ? status(item.advisory.severity, severityColors[item.advisory.severity]) : '—',
          status(item.status, accent[item.status]),
          ve ? status(vexLabels[ve.state] || ve.state, accent[ve.state] || 'neutral') : '—',
          item.matrix ? item.matrix.map(m => escape(m.coordinate)).join('<br>') :
            escape(item.reason || `${item.before || '—'} → ${item.after || '—'}`),
          item.proposal ? btn('Ma trận', 'live-evidence', item.proposal, 'quiet concise') :
            item.advisory ? btn('Chi tiết', 'live-advisory', item.advisory.id + '/' + item.component, 'quiet concise') : '—',
        ];
      });
      const firstSc = Object.keys(sdiffMap).find(k => sdiffMap[k]?.available && !sdiffMap[k]?.error);
      const beforeTotal = firstSc ? sdiffMap[firstSc].before_count : (error ? '—' : details.totals.before ?? '—');
      return pageHead('Tác động lỗ hổng', context(), choice() + link('⇄ Trước / Sau', 'before-after') + btn('↓ Xuất SBOM / VEX', 'live-exports')) +
        (error ? `<p class="callout warning card-head">${escape(error)}</p>` : '') +
        `<div class="grid metrics">${metric('⇤','Phát hiện TRƯỚC khôi phục',beforeTotal, firstSc ? `Quét ${firstSc.toUpperCase()} trên SBOM trước khôi phục` : 'Cặp component–advisory')}
        ${metric('⇥','Phát hiện SAU (chưa VEX)',firstSc ? sdiffMap[firstSc].after_no_vex_count : (error ? '—' : details.totals.after),'Sau khi khôi phục thành phần ẩn','amber')}
        ${metric('✓','Đã loại FP nhờ VEX',vex.filter(v => ['resolved_with_pedigree','not_affected'].includes(v.state)).length,'Xác minh ở mức method','green')}
        ${metric('◇','Khẳng định lỗi',vex.filter(v => v.state === 'affected').length,'Khớp mã lỗi ở mức hàm',vex.some(v => v.state === 'affected') ? 'red' : 'green')}</div>` +
        (msRows.length ? `<div class="section-gap">${card('Đối chiếu End-to-End qua Scanner thật (Trước khôi phục → Sau khôi phục + VEX)',
          'Chạy trực tiếp trên SBOM trước khôi phục và CycloneDX 1.6 + companion VEX sau khôi phục',
          table(['Scanner','Cơ chế VEX','Trước khôi phục','Sau (chưa VEX)','Sau (+ VEX)','In-Triage','Mới phát hiện (+FN)','Đã lọc nhờ VEX (-FP)'], msRows),
          link('Xem chi tiết Trước / Sau →', 'before-after', 'text-link'))}</div>` : '') +
        `<div class="section-gap">${card('Chi tiết advisory & Bằng chứng mức Method', row.payload.baseline ? '' : 'Inventory từ JAR · Đối chiếu đầy đủ xem ở tab Trước / Sau',
          filterable(['Advisory','Component','Mức độ','Trạng thái tọa độ','Bằng chứng Method-VEX','Phiên bản / lý do',''],rows,'Chưa có advisory khớp trong snapshot đã quét.'))}</div>`;
    }

    function evaluatedFindings() {
      return row.payload.impact[target].findings.filter(f => f.advisory && ['Newly detected','Unchanged','No baseline'].includes(f.status));
    }

    function advisory(value) {
      const [id, component] = value.split('/');
      const found = row.payload.impact[target].findings.find(f => f.advisory?.id === id && f.component === component);
      const a = found.advisory;
      const ve = (row.payload.vex_evidence || []).find(v => v.cve === id || v.osv_id === id);
      showDialog(id, `<p>${escape(a.title)}</p><dl class="dl"><dt>Component</dt><dd>${escape(found.name)}</dd>
        <dt>Trạng thái theo version</dt><dd>${escape(found.status)}</dd>
        <dt>Bằng chứng mã (Method-VEX)</dt><dd>${ve ? `${status(vexLabels[ve.state] || ve.state, accent[ve.state])} · ${escape(ve.detail)}` : 'Chưa có chữ ký method cho advisory này'}</dd>
        <dt>Bản vá trong advisory</dt><dd>${escape(a.fixed.join(', ') || 'Chưa có')}</dd></dl>
        <div class="actions">${a.links.map(url => `<a class="button" href="${escape(url)}" target="_blank" rel="noopener noreferrer">Mở nguồn advisory</a>`).join('')}</div>`);
    }

    function pathTo(component) {
      const {components, edges, root} = row.payload.variants[target];
      const queue = [['root']];
      const visited = new Set(['root']);
      for (const path of queue) {
        const tail = path.at(-1);
        if (tail === component) return [root, ...path.slice(1).map(id => components.find(c => c.id === id)?.name || id)];
        for (const e of edges.filter(e => e.from === tail)) {
          if (!visited.has(e.to)) {
            visited.add(e.to);
            queue.push([...path, e.to]);
          }
        }
      }
      return [];
    }

    function dependencies() {
      const unavailable = available('Khám phá phụ thuộc');
      if (unavailable) return unavailable;
      const items = row.payload.variants[target].components;
      const matches = evaluatedFindings();
      return pageHead('Khám phá phụ thuộc', context(), choice()) +
        card('Đường dẫn từ root', '', filterable(['Component', 'Version', 'Quan hệ', 'Advisory'], items.map(c => {
          const path = pathTo(c.id);
          return [escape(c.name), escape(c.scan_version || c.version || '—'),
            path.length ? `${pill(path.length === 2 ? 'Trực tiếp' : 'Bắc cầu', 'neutral')} <span class="subline">${path.map(escape).join(' → ')}</span>` :
              status('Chưa có đường dẫn khai báo', 'neutral'),
            matches.filter(f => f.component === c.id).map(f => status(f.advisory.severity, severityColors[f.advisory.severity])).join(' ') || '—'];
        }), 'Chưa có component.'));
    }

    function remediation() {
      const unavailable = available('Hướng xử lý');
      if (unavailable) return unavailable;
      const hits = evaluatedFindings();
      const vexByCve = Object.fromEntries((row.payload.vex_evidence || []).map(v => [v.cve, v]));
      return pageHead('Hướng xử lý', context(), choice()) + `<div class="stack">${hits.length ? hits.map(f => {
        const path = pathTo(f.component);
        const ve = vexByCve[f.advisory.id];
        return card(escape(f.name), escape(f.advisory.id), `<dl class="dl"><dt>Phiên bản trong revision</dt><dd>${escape(f.after || '—')}</dd>
        <dt>Mốc vá trong advisory</dt><dd>${escape(f.advisory.fixed.join(', ') || 'Chưa có dữ liệu')}</dd>
        <dt>Bằng chứng Method-VEX</dt><dd>${ve ? `${status(vexLabels[ve.state] || ve.state, accent[ve.state])} (${escape(ve.detail)})` : 'Chưa có chữ ký method'}</dd>
        <dt>Đường dẫn</dt><dd>${path.length ? path.map(escape).join(' → ') : 'Chưa xác định'}</dd></dl>`, btn('Chi tiết advisory', 'live-advisory', f.advisory.id + '/' + f.component));
      }).join('') : card('Chưa có đề xuất', '', '<p class="empty">Chưa có phát hiện đủ dữ liệu cho phiên bản đang xem.</p>')}</div>`;
    }

    function history() {
      const records = workspace.analyses.map(a => {
        const r = workspace.releases.find(r => a.release === r.id);
        const p = workspace.projects.find(p => r?.project === p.id);
        return {a, name: (p?.name || '') + ' · ' + (r?.name || '')};
      });
      const options = records.filter(({a}) => a.status === 'complete').map(({a, name}) => [a.id, name + ' · ' + formatTime(a.created)]);
      const compared = comparison ? `<dl class="dl"><dt>Advisory mới khớp</dt><dd>${escape(comparison.new.map(a => a.advisory + ' · ' + a.component).join(', ') || '—')}</dd>
        <dt>Advisory không còn khớp</dt><dd>${escape(comparison.removed.map(a => a.advisory + ' · ' + a.component).join(', ') || '—')}</dd>
        <dt>Đủ dữ liệu để quét</dt><dd>${comparison.coverage.left} → ${comparison.coverage.right}</dd><dt>Snapshot</dt><dd>${clip(comparison.snapshot)}</dd></dl>` +
        (comparison.warning ? `<p class="callout warning">${escape(comparison.warning)}</p>` : '') +
        table(['Component','Trước','Sau','Thay đổi'], comparison.changes.map(c => [escape(c.key), escape(c.left.join(', ') || '—'), escape(c.right.join(', ') || '—'), escape(c.status)])) : '';
      return pageHead('Lịch sử phân tích', context()) + `<div class="stack">${card('Các lượt phân tích','',records.length ?
        table(['Release','Thời điểm','Phiên bản lõi','Trạng thái',''],records.map(({a, name}) => [escape(name), formatTime(a.created), coreLabel(a.core_version),
          status(stages[a.status], 'neutral'),btn('Mở','live-open',a.id,'quiet concise')])) : '<p class="empty">Chưa có phân tích.</p>')}
        ${card('So sánh release', 'Dùng bản đã duyệt của mỗi lượt phân tích.', options.length > 1 ?
          `<form data-form-live="compare" class="form-row"><div class="form-grid"><label class="field"><span class="field-label">Trước</span>${select('left', options, comparison?.left || options[1][0])}</label>
          <label class="field"><span class="field-label">Sau</span>${select('right', options, comparison?.right || options[0][0])}</label></div>
          <p class="callout warning" data-error role="alert" hidden></p><div><button class="button primary">So sánh</button></div></form>${compared}` :
          '<p class="empty">Cần hai lượt phân tích đã hoàn tất.</p>')}
        ${card('Lịch sử kiểm duyệt', 'Lượt phân tích đang mở', reviewEvents())}</div>`;
    }

    function renderRiskCoverageSvg(rcByMethod) {
      const series = [
        ['P4_representative_vex', '#117253', 'P4 (Ours + VEX)'],
        ['P3_representative_pedigree', '#5138c5', 'P3 (Pedigree only)'],
        ['B3_greedy_origin5', '#d97706', 'Greedy origin5'],
        ['B1_syft', '#0284c7', 'Syft'],
        ['B2_unshade', '#a52e43', 'Unshade (exact)'],
      ].filter(([k]) => rcByMethod?.[k]?.points?.length);
      if (!series.length) return '<p class="empty">Chưa có dữ liệu đường cong Risk–Coverage.</p>';

      const W = 620, H = 240, padL = 48, padR = 20, padT = 16, padB = 34;
      const plotW = W - padL - padR, plotH = H - padT - padB;
      const maxRisk = Math.max(0.25, ...series.flatMap(([k]) => rcByMethod[k].points.map(p => p.risk)));
      const x = cov => padL + cov * plotW;
      const y = risk => padT + plotH - (risk / maxRisk) * plotH;

      const grid = [0, 0.25, 0.5, 0.75, 1.0].map(c =>
        `<line x1="${x(c)}" y1="${padT}" x2="${x(c)}" y2="${H - padB}" stroke="#edf0f5" />` +
        `<text x="${x(c)}" y="${H - 12}" text-anchor="middle" font-size="10" fill="#626c83">${Math.round(c * 100)}%</text>`
      ).join('') + [0, 0.5, 1.0].map(f => {
        const rv = f * maxRisk;
        return `<line x1="${padL}" y1="${y(rv)}" x2="${W - padR}" y2="${y(rv)}" stroke="#edf0f5" />` +
          `<text x="${padL - 8}" y="${y(rv) + 3}" text-anchor="end" font-size="10" fill="#626c83">${rv.toFixed(2)}</text>`;
      }).join('');

      const paths = series.map(([k, color]) => {
        const pts = rcByMethod[k].points;
        const coords = pts.map(p => `${x(p.coverage).toFixed(1)},${y(p.risk).toFixed(1)}`).join(' ');
        const dots = pts.map(p => `<circle cx="${x(p.coverage).toFixed(1)}" cy="${y(p.risk).toFixed(1)}" r="3.5" fill="${color}" />`).join('');
        return `<polyline fill="none" stroke="${color}" stroke-width="2.3" points="${coords}" />${dots}`;
      }).join('');

      const legend = series.map(([k, color, label]) =>
        `<span><i class="chart-dot" style="background:${color}"></i>${escape(label)} (AURC=${rcByMethod[k].aurc.toFixed(4)})</span>`
      ).join('');

      return `<svg class="svg-chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Biểu đồ Risk-Coverage">
        ${grid}
        <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${H - padB}" stroke="#cbd5e1" />
        <line x1="${padL}" y1="${H - padB}" x2="${W - padR}" y2="${H - padB}" stroke="#cbd5e1" />
        ${paths}
        <text x="${padL + plotW / 2}" y="${H - 1}" text-anchor="middle" font-size="10" fill="#464e65">Độ phủ quyết định (Coverage)</text>
      </svg><div class="chart-legend">${legend}</div>`;
    }

    function renderSuiteView(suite) {
      if (!suite) return card('Đang tải benchmark…', '', '<p class="empty">Đang đọc số liệu từ kho kết quả.</p>');
      if (suite.error) return card('Chưa có dữ liệu', '', `<p class="empty">${escape(suite.error)}</p>`);
      const d = suite.data;

      if (suite.id === 'census-v51') {
        const pw = d.watchlist || {};
        const s1 = d.study1 || {};
        const s2 = d.study2 || {};
        const s3 = d.study3 || {};
        const s4 = d.study4 || {};
        const perf = pw.isolated_runtime_benchmark || {};
        const f1 = s1.funnel || {};
        const uv1 = s1.unseen_adjacent_releases || {};
        const o2 = s2.ours_v51_zero_curation || {};
        const h3 = s3.hidden_cve_verification || {};
        const t4 = s4.totals || {};
        const af4 = s4.alert_fatigue_totals || {};
        const pct = v => v === null || v === undefined ? '—' : `${(Number(v) * 100).toFixed(1)}%`;

        const summaryRows = [
          ['<strong>Production Watchlist DB</strong>', `${pw.distinct_ga_count ?? 0} GAs / ${pw.ref_jar_count ?? 0} JARs (${pw.db_size_mb ?? '—'} MB)`, `Mở nguội ${perf.cold_open_ms ?? '—'} ms · Peak RSS ${perf.peak_vm_hwm_mb ?? '—'} MB`],
          ['<strong>Study 1 · 1.000 Unseen OSV CVEs</strong>', `${s1.sample_size ?? 0} CVEs (${s1.distinct_gas ?? 0} GAs)`, `Giải tự động ${f1.resolved_total ?? 0}/1000 (${pct(f1.conditional_resolution_given_commit)} khi có commit) · Unseen Acc <strong>${pct(uv1.decided_accuracy)}</strong> (${uv1.total_unseen_jars_tested ?? 0} JARs)`],
          ['<strong>Study 2 · Debian Backports</strong>', `${s2.harvested_pairs ?? 0} cặp (${s2.harvested_jars ?? 0} JARs)`, `<strong>0 FP / 0 FN</strong> (Prec ${pct(o2.decided_precision)}, Rec ${pct(o2.decided_recall)}) · Gỡ ${o2.post_tn_fp_eliminated ?? 0}/${s2.auto_resolved_pairs ?? 0} FP (McNemar p=0.0039)`],
          ['<strong>Study 3 · Maven Uber-JARs</strong>', `${s3.jars_scanned ?? 0} uber-JARs (2020–2026)`, `${pct(s3.hidden_component_prevalence)} ẩn phụ thuộc · <strong>${h3.silent_confirmed_missed_by_all_3_scanners ?? 0} silent CVEs</strong> (audit 50/50 = 100%)`],
          ['<strong>Study 4 · 21 Official Docker Images</strong>', `${t4.total_unique_jars_scanned ?? 0} JARs (${(t4.total_classes_parsed || 0).toLocaleString()} classes)`, `${t4.images_with_hidden_shaded_components ?? 0}/${s4.images_audited_ok ?? 0} ảnh ẩn phụ thuộc · <strong>${t4.total_silent_confirmed_cves_missed_by_all ?? 0} silent CVEs</strong> · Gỡ ${pct(af4.decided_fp_or_unreachable_reduction_rate)} cảnh báo giả`],
        ];
        const dockerRows = (s4.images || []).map(im => {
          const ba = im.baseline_alerts || {};
          const hs = im.hidden_shaded || {};
          const af = im.alert_fatigue_reduction || {};
          return [
            `<code>${escape(im.resolved_ref)}</code>`,
            escape(im.domain || ''),
            String(im.unique_jars_scanned ?? 0),
            `${ba.trivy_unique_ga_cves ?? 0} / ${ba.grype_unique_ga_cves ?? 0} / ${ba.osv_unique_ga_cves ?? 0}`,
            `${hs.hidden_in_archive_count ?? 0} / ${hs.hidden_in_image_count ?? 0}`,
            hs.silent_confirmed_cves_missed_by_all ? status(String(hs.silent_confirmed_cves_missed_by_all), 'red') : status('0', 'green'),
            `${af.cleared_not_affected_or_patched ?? 0} / ${af.scanner_alerts_evaluated ?? 0}`,
          ];
        });
        return `<div class="stack">
          <div class="grid metrics">
            ${metric('◈','Watchlist Prod DB',`${pw.ref_jar_count ?? 0} JARs`,`${pw.distinct_ga_count ?? 0} GAs · ${perf.peak_vm_hwm_mb ?? '—'} MB RSS`,'green')}
            ${metric('⚡','1.000 Unseen CVEs',pct(uv1.decided_accuracy),`Prec ${pct(uv1.precision_decided)} · Rec ${pct(uv1.recall_decided)}`,'green')}
            ${metric('✓','Debian Backports',`${o2.post_tn_fp_eliminated ?? 0}/${s2.auto_resolved_pairs ?? 0}`,`0 FP / 0 FN · McNemar p=0.0039`,'green')}
            ${metric('⚑','Silent CVEs thực địa',`${(h3.silent_confirmed_missed_by_all_3_scanners || 0)} + ${(t4.total_silent_confirmed_cves_missed_by_all || 0)}`,`Maven Uber-JARs + 21 Docker Images`,'amber')}
          </div>
          ${card(suite.title, 'Tổng hợp 4 nghiên cứu thực địa đóng băng SHA-256 (không cherry-picking)',
            table(['Nghiên cứu','Quy mô thực địa','Kết quả nổi bật (v5.1 Frozen)'], summaryRows))}
          ${card('Chi tiết kiểm toán 21 Official Production Java Docker Images (Study 4)', 'Đối đầu trực tiếp Trivy + Grype + OSV-Scanner trên cùng image digest',
            table(['Docker Image','Lĩnh vực','Unique JARs','Trivy / Grype / OSV','Ẩn (Archive / Image)','Silent CVEs','Gỡ FP / Đánh giá'], dockerRows))}
        </div>`;
      }

      if (suite.id === 'vul4j-sota') {
        const sbc = d.summary_by_condition || {};
        const allCond = sbc.ALL_CONDITIONS || {};
        const ours = allCond.Ours_v5_1 || allCond['Ours_v5.1'] || {};
        const jara = allCond.Jaralyzer_CPG_ICSE2026 || {};
        const ppt = allCond.PPT4J_ICSE2024 || {};
        const pct = v => v === null || v === undefined ? '—' : `${(Number(v) * 100).toFixed(1)}%`;
        const rows = [];
        for (const cond of ['C1_standard', 'C2_debug_stripped', 'C3_shaded_relocated', 'C4_proguard_opt', 'ALL_CONDITIONS']) {
          const cdata = sbc[cond];
          if (!cdata) continue;
          for (const m of ['Ours_v5.1', 'Jaralyzer_CPG_ICSE2026', 'PPT4J_ICSE2024', 'jNorm_MethodHash']) {
            const ms = cdata[m];
            if (!ms) continue;
            const isOurs = m === 'Ours_v5.1';
            rows.push([
              `<code>${escape(cond)}</code>`,
              isOurs ? `<strong>${escape(m)}</strong>` : escape(m),
              pct(ms.coverage),
              isOurs ? `<strong>${pct(ms.accuracy_overall)}</strong>` : pct(ms.accuracy_overall),
              pct(ms.accuracy_decided),
              pct(ms.precision),
              pct(ms.recall_overall),
              isOurs ? `<strong>${pct(ms.f1_overall)}</strong>` : pct(ms.f1_overall),
              `${ms.median_ms ?? '—'} ms`,
            ]);
          }
        }
        return `<div class="stack">
          <div class="grid metrics">
            ${metric('★','Ours v5.1 (All 4 cond)',pct(ours.accuracy_overall),`Decided ${pct(ours.accuracy_decided)} · F1 ${pct(ours.f1_overall)}`,'green')}
            ${metric('⚡','Tốc độ trung vị',`${ours.median_ms ?? '—'} ms`,`~325x nhanh hơn Jaralyzer/PPT4J`,'green')}
            ${metric('△','vs Jaralyzer-CPG',pct(jara.accuracy_overall),`McNemar p = 4.17e-7`,'amber')}
            ${metric('△','vs PPT4J (ICSE 24)',pct(ppt.accuracy_overall),`McNemar p < 1e-20`,'amber')}
          </div>
          ${card(suite.title, `${d.cases_count ?? 42} CVE Vul4J chưa thấy × 2 phiên bản × 4 điều kiện nhị phân (gồm ProGuard 7.10.0)`,
            table(['Điều kiện','Phương pháp','Coverage','Overall Acc','Decided Acc','Precision','Recall (All)','F1 (All)','Median Latency'], rows))}
        </div>`;
      }

      if (suite.id === 'pilot-ablation') {
        const fmt = v => v === null || v === undefined ? '—' : Number(v).toFixed(2);
        const rows = Object.entries(d).filter(([k]) => !k.startsWith('_')).map(([, item]) => [
          `<strong>${escape(item.label)}</strong>`,
          escape(item.db),
          `${fmt(item.in_scope.precision)} / ${fmt(item.in_scope.recall)} / ${item.in_scope.fp} FP`,
          `${fmt(item.out_of_scope.precision)} / ${fmt(item.out_of_scope.recall)} / ${item.out_of_scope.fp} FP (${item.out_of_scope.in_triage} ?)`,
          `${fmt(item.all.precision)} / ${fmt(item.all.recall)} / <strong>${fmt(item.all.f1)}</strong>`,
        ]);
        return card(suite.title, 'Tách bạch phạm vi thiết kế của Unshade vs độ giàu kho tham chiếu (OSV-only vs Full DB + Pure-Python Norm + Method-VEX)',
          table(['Phương pháp','Kho tham chiếu','Trong phạm vi Unshade','Ngoài phạm vi Unshade','Toàn bộ 107 biến thể (P / R / F1)'], rows));
      }

      if (suite.id === 'ondemand-scale') {
        const u = d.unseen_adjacent_releases || {};
        const scRows = Object.entries(d.status_counts || {}).map(([st, cnt]) => [
          `<code>${escape(st)}</code>`, String(cnt), `${((cnt / Math.max(1, d.sample_size)) * 100).toFixed(1)}%`
        ]);
        return `<div class="stack">
          <div class="grid metrics">
            ${metric('◎','Mẫu OSV Maven',`${d.sample_size}`,`${d.distinct_gas} thư viện GA khác nhau`,'green')}
            ${metric('⚡','Tự động giải được',`${Math.round((d.auto_resolution_rate || 0) * 100)}%`,`${d.status_counts?.resolved || 0}/${d.sample_size} CVE`,'green')}
            ${metric('✓','Unseen Precision',`${u.precision_decided ?? '—'}`,`${u.unseen_vuln_tp ?? 0} TP / ${u.unseen_fixed_fp ?? 0} FP`,'green')}
            ${metric('↺','Unseen Recall (decided)',`${u.recall_decided ?? '—'}`,`${u.unseen_vuln_tp ?? 0} TP / ${u.unseen_vuln_fn ?? 0} FN`,'amber')}
          </div>
          ${card(suite.title, 'Đánh giá tự động hóa OSV → GitHub .patch → Maven Central (không cấu hình thủ công)',
            table(['Trạng thái','Số CVE','Tỉ lệ'], scRows))}
        </div>`;
      }

      // E2E suites (heldout-e2e or real-e2e)
      const scanners = d.scanners || ['trivy'];
      if (!scanners.includes(activeScanner)) activeScanner = scanners[0];
      const sq = d.sbom_quality || {};
      const fmt3 = v => v === null || v === undefined ? '—' : Number(v).toFixed(3);
      const scannerBtns = scanners.map(s =>
        `<button class="button concise ${s === activeScanner ? 'active' : ''}" data-action="live-scanner" data-value="${s}">${s.toUpperCase()}</button>`
      ).join('');

      const mRows = (d.methods || []).map(m => {
        const st = d.scanner_metrics[activeScanner][m];
        const rc = d.risk_coverage[activeScanner][m];
        return [
          `<code>${escape(m)}</code>`,
          `${st.decided}/${st.total} (${Math.round(st.coverage * 100)}%)`,
          String(st.tp),
          status(String(st.fp), st.fp ? 'red' : 'green'),
          status(String(st.fn), st.fn ? 'red' : 'green'),
          String(st.in_triage),
          fmt3(st.precision),
          fmt3(st.recall),
          `<strong>${fmt3(st.f1)}</strong>`,
          fmt3(st.selective_risk),
          fmt3(rc.aurc),
        ];
      });

      const mcRows = Object.entries(d.matched_coverage_vs_P4?.[activeScanner] || {}).map(([base, mc]) => [
        `<code>${escape(base)}</code>`,
        String(mc.matched_decisions),
        `${mc.baseline.errors.toFixed(2)} (risk ${mc.baseline.risk.toFixed(3)})`,
        `${mc.candidate.errors.toFixed(2)} (risk ${mc.candidate.risk.toFixed(3)})`,
        status((mc.risk_reduction >= 0 ? '+' : '') + mc.risk_reduction.toFixed(3), mc.risk_reduction > 0 ? 'green' : 'neutral'),
      ]);

      const gapRows = Object.entries(d.scanner_consumption_gap || {}).map(([sc, g]) => [
        `<strong>${sc.toUpperCase()}</strong>`,
        String(g.p3_pedigree_fp),
        status(String(g.p4_vex_fp), g.p4_vex_fp ? 'amber' : 'green'),
        status((g.fp_reduced_by_vex >= 0 ? '-' : '+') + Math.abs(g.fp_reduced_by_vex) + ' FP', g.fp_reduced_by_vex > 0 ? 'green' : 'neutral'),
        `${g.p3_pedigree_fn} → ${g.p4_vex_fn}`,
      ]);

      return `<div class="stack">
        <div class="grid metrics">
          ${metric('▤','Gói ngoài (nội tại)',`${sq.outer_gav_intrinsic_correct}/${sq.maven_queries}`,`${Math.round((sq.outer_gav_intrinsic_rate || 0) * 100)}% không tra checksum`,'green')}
          ${metric('⇄','Quan hệ đủ',`${sq.full_edge_correct?.Ours_v5_origin_aware ?? sq.full_edge_correct?.Ours_scoped_origin5 ?? 0}/${sq.embedded_queries}`,`Greedy: ${sq.full_edge_correct?.B3_greedy_origin5 ?? 0}/${sq.embedded_queries}`,'green')}
          ${metric('◈','Tương đương Advisory',`${sq.version_advisory_equivalent_correct ?? 0}/${sq.embedded_queries}`,`Scan-ready: ${Math.round((sq.advisory_equivalence?.scan_ready_rate || 0) * 100)}%`,'green')}
          ${metric('⚡','Wrapper Shadowing cứu',`+${sq.wrapper_shadowing_recovered ?? 0}`,`Per-GA scoped vs Greedy`,'amber')}
        </div>
        ${card(`Kết quả End-to-End qua Scanner thật (${activeScanner.toUpperCase()})`,
          `${d.query_count} JAR · So sánh công bằng Baseline (Metadata / Syft / Unshade / Greedy) với 4 chính sách P1–P4`,
          `<div class="tab-bar">${scannerBtns}</div>` +
          table(['Phương pháp','Độ phủ','TP','FP','FN','In-Triage','Precision','Recall','F1','Risk','AURC'], mRows))}
        <div class="grid two">
          ${card(`Đường cong Risk–Coverage (${activeScanner.toUpperCase()})`, 'Đánh giá riêng cho thuật toán biết từ chối (càng thấp càng tốt)', renderRiskCoverageSvg(d.risk_coverage?.[activeScanner]))}
          ${card(`So sánh tại cùng độ phủ (${activeScanner.toUpperCase()})`, 'P4_representative_vex so với từng baseline ở đúng mức quyết định chung',
            table(['Baseline','Ca chung','Lỗi Baseline','Lỗi P4','Giảm Risk'], mcRows))}
        </div>
        ${card('Scanner Consumption Gap (P3 Pedigree vs P4 VEX)', 'Đo trực tiếp việc Trivy / Grype / OSV-Scanner tiêu thụ pedigree so với VEX companion',
          table(['Scanner','FP với P3 (pedigree)','FP với P4 (+ VEX)','Giảm FP nhờ VEX','FN (P3 → P4)'], gapRows))}
      </div>`;
    }

    function research() {
      const methods = [...Object.entries(engineNames), ['exact','Containment đầy đủ']];
      const suites = config.research_suites || [
        {id: 'pilot-ablation', title: 'Ablation Unshade', available: true},
        {id: 'heldout-e2e', title: 'Held-out E2E (30 JAR)', available: true},
        {id: 'real-e2e', title: 'Tập thực tế mở rộng', available: true},
      ];
      const tabs = suites.map(s =>
        `<button class="button ${s.id === activeSuiteId ? 'active' : ''}" data-action="live-suite" data-value="${s.id}">${escape(s.title)}${s.available ? '' : ' (Chưa chạy)'}</button>`
      ).join('');
      const currentSuite = suiteCache[activeSuiteId];
      if (!currentSuite) {
        loadSuite(activeSuiteId).then(() => { if (route() === 'lab') render(); });
      }
      return pageHead('Research Lab', 'Ablation Unshade, Benchmark End-to-End trên Trivy/Grype/OSV-Scanner và Đánh giá riêng thuật toán.') +
        `<div class="tab-bar">${tabs}</div>` +
        renderSuiteView(currentSuite) +
        `<div class="section-gap">${card('Chấm lại CSV pilot gốc (Legacy)', '', `<form data-form-live="benchmark" class="form-row"><div class="form-grid">
        <label class="field"><span class="field-label">Phương pháp</span>${select('method', methods, benchmark?.methods[0].id || 'jnorm')}</label>
        <label class="field"><span class="field-label">Baseline</span>${select('baseline', methods, benchmark?.methods[1].id || 'exact')}</label></div>
        <p class="callout warning" data-error role="alert" hidden></p><div><button class="button">Chấm lại pilot</button></div></form>` +
        (benchmark ? '<div class="section-gap">' + table(['Phương pháp','Precision','Recall','F1','Version accuracy','Ca sai'],
          benchmark.methods.map(m => [escape(engineNames[m.id] || 'Containment đầy đủ'), ...[m.precision,m.recall,m.f1,m.version_accuracy]
            .map(score => score === null ? '—' : score.toFixed(3)), m.errors.length])) + '</div>' : ''))}</div>`;
    }

    function settings() {
      const refs = config.references || {};
      const sc = config.scanners || {};
      return pageHead('Settings', 'Tài nguyên của dịch vụ phân tích cục bộ.') +
        `<div class="stack">${card('Tài nguyên cục bộ & Scanners','',`<dl class="dl">
        <dt>Lõi phân tích</dt><dd>${coreLabel(config.core_version)} · ${escape(config.jar_matcher || 'Chưa ghi matcher')}</dd>
        <dt>Snapshot OSV Maven</dt><dd><code>${escape(config.snapshot?.sha256 || 'Chưa cài')}</code></dd>
        <dt>OSV-Scanner</dt><dd>${sc.osv ? status('Sẵn sàng (Offline)', 'green') : status('Chưa cài', 'amber')}</dd>
        <dt>Trivy (CycloneDX VEX)</dt><dd>${sc.trivy ? status('Sẵn sàng (Offline DB)', 'green') : status('Chưa cài', 'amber')}</dd>
        <dt>Grype (OpenVEX)</dt><dd>${sc.grype ? status('Sẵn sàng (Offline DB)', 'green') : status('Chưa cài', 'amber')}</dd>
        <dt>Kho Pure-Python Norm</dt><dd>${refs.norm?.available ? `${escape(refs.norm.file || refs.norm.id)} · <strong>${refs.norm.count}</strong> JAR tham chiếu` : 'Chưa cài'}</dd>
        <dt>Chữ ký Method-VEX</dt><dd><strong>${config.method_forms || 0}</strong> CVE có bằng chứng bytecode mức method</dd>
        </dl>`)}</div>`;
    }

    const views = {overview, projects, new: newAnalysis, 'before-after': beforeAfter, 'jar-explorer': jarExplorer, audit, recovery, vulnerabilities, dependencies, remediation, history, lab: research, settings};

    function syncInputs(form) {
      const mode = form.elements.mode.value;
      const sbom = form.elements.sbom;
      const jar = form.elements.jar;
      sbom.disabled = sbom.closest('label').hidden = mode === 'artifact-only';
      jar.disabled = jar.closest('label').hidden = mode === 'sbom-only';
      sbom.required = !sbom.disabled;
      jar.required = !jar.disabled;
    }

    function render(focus = false) {
      const page = route();
      const name = row?.project_name || 'Workspace';
      document.title = routeNames[page] + ' · SBOM Studio';
      document.querySelector('#workspace-context').innerHTML =
        `<a class="project-switch" href="#projects"><span class="project-mark" aria-hidden="true">SB</span>
        <span class="project-name"><strong>${escape(name)}</strong><small>${escape(row?.release_name || 'Java / Maven')}</small></span></a>`;
      document.querySelector('#navigation').innerHTML = routes.map(([label, items]) =>
        `<div class="nav-title">${label}</div>` + items.map(([id,text,icon]) =>
          `<a class="nav-link" href="#${id}"${page === id ? ' aria-current="page"' : ''}><span class="nav-icon" aria-hidden="true">${icon}</span>${text}</a>`).join('')).join('');
      document.querySelector('#breadcrumbs').innerHTML = '<a href="#projects">Projects</a><span aria-hidden="true">/</span><strong>' +
        escape(name) + '</strong><span aria-hidden="true">/</span><span>' + routeNames[page] + '</span>';
      const footer = document.querySelector('.rail-footer small');
      footer.innerHTML = '<i></i> Dịch vụ cục bộ v2';
      document.querySelector('.topbar-end .pill').innerHTML = '<span class="dot"></span> Multi-Scanner + VEX';
      if (dialog.open) dialog.close();
      main.innerHTML = views[page]();
      const analysisForm = document.querySelector('[data-form-live=analysis]');
      if (analysisForm) {
        syncInputs(analysisForm);
        renderUploadJarPreview();
      }
      if (focus) {
        window.scrollTo(0,0);
        main.focus();
      }
    }

    function editName(project) {
      showDialog(project ? 'Thêm release' : 'Tạo project', `<form data-form-live="name" data-id="${project}" class="form-row">
        <label class="field"><span class="field-label">${project ? 'Tên release' : 'Tên project'}</span><input name="name" maxlength="100" required></label>
        <p class="callout warning" data-error role="alert" hidden></p><div><button class="button primary">Lưu</button></div>
        </form>`);
    }

    function localDownload(url, name) {
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = name || '';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
    }

    async function download(kind) {
      const response = await fetch(`/api/v1/analyses/${row.id}/exports/${kind}?target=${target}`);
      if (!response.ok) throw new Error((await response.json()).detail);
      const filename = response.headers.get('content-disposition')?.match(/filename="([^"]+)"/)?.[1];
      const url = URL.createObjectURL(await response.blob());
      localDownload(url, filename);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    const actions = {
      close: () => dialog.close(),
      'live-project': () => editName(''),
      'live-release': editName,
      'live-open': openAnalysis,
      'live-open-ba': id => openAnalysis(id, 'before-after'),
      'live-open-jar': id => openAnalysis(id, 'jar-explorer'),
      'live-new-for': id => { selectedRelease = id; go('new'); },
      'live-evidence': evidence,
      'live-advisory': advisory,
      'live-export': download,
      'live-suite': async id => { activeSuiteId = id; await loadSuite(id); render(); },
      'live-scanner': id => { activeScanner = id; render(); },
      'live-ba-scanner': id => { baScanner = id; render(); },
      'live-ba-doc-tab': id => { baAfterDocTab = id; render(); },
      'live-jar-toggle': dirPath => {
        if (jarExpanded.has(dirPath)) jarExpanded.delete(dirPath);
        else jarExpanded.add(dirPath);
        const list = document.querySelector('#jar-tree-list');
        const cached = row && jarTreeCache[row.id];
        if (list && cached?.tree) {
          list.innerHTML = renderJarTreeList(cached.tree, jarExpanded, jarSelectedPath, {filter: jarFilter, query: jarSearch, trie: cached.trie});
        } else {
          render();
        }
      },
      'live-jar-select': entryPath => {
        jarSelectedPath = entryPath || '';
        render();
      },
      'live-jar-filter': id => { jarFilter = id; render(); },
      'live-jar-jump': prefix => {
        jarFilter = 'all';
        jarSearch = prefix;
        render();
      },
      'live-jar-expand-top': () => {
        const cached = row && jarTreeCache[row.id];
        if (cached?.trie) {
          for (const child of cached.trie.children.values()) {
            if (child.isDir) jarExpanded.add(compactDir(child).node.path);
          }
        }
        render();
      },
      'live-jar-collapse': () => {
        jarExpanded = new Set();
        render();
      },
      'live-preview-toggle': dirPath => {
        if (!jarUploadPreview?.expanded) return;
        if (jarUploadPreview.expanded.has(dirPath)) jarUploadPreview.expanded.delete(dirPath);
        else jarUploadPreview.expanded.add(dirPath);
        renderUploadJarPreview();
      },
      'live-preview-select': entryPath => {
        if (!jarUploadPreview?.tree) return;
        const s = jarUploadPreview.tree.summary || {};
        if (entryPath === s.manifest_path || s.pom_properties_contents?.[entryPath]) {
          jarUploadPreview.selectedMeta = entryPath;
          renderUploadJarPreview();
        } else {
          notify('Bấm "Phân tích tệp" rồi mở tab Cấu trúc JAR để xem nội dung / giải mã bytecode tệp này.');
        }
      },
      'live-ba-json-toggle': async () => {
        baJsonOpen = !baJsonOpen;
        render();
        if (baJsonOpen) {
          await loadSbomDiff();
          render();
        }
      },
      'live-ba-copy': async side => {
        const diff = await loadSbomDiff();
        if (!diff) return;
        let text = '';
        if (side === 'before') text = JSON.stringify(diff.before_sbom, null, 2);
        else if (baAfterDocTab === 'sbom') text = JSON.stringify(diff.after_sbom, null, 2);
        else if (baAfterDocTab === 'cyclonedx_vex') text = diff.cyclonedx_vex ? JSON.stringify(diff.cyclonedx_vex, null, 2) : '';
        else if (baAfterDocTab === 'openvex') text = diff.openvex ? JSON.stringify(diff.openvex, null, 2) : '';
        else text = diff.osv_toml || '';
        if (!text) return notify('Không có nội dung để sao chép.');
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(text);
          notify('Đã sao chép vào clipboard.');
        } else {
          notify('Trình duyệt không hỗ trợ clipboard tự động.');
        }
      },
      'live-exports': () => showDialog('Xuất SBOM & VEX', `<div class="form-row">${Object.entries({
        'cyclonedx-before': 'CycloneDX SBOM TRƯỚC khôi phục (*.before.cdx.json)',
        cyclonedx: 'CycloneDX 1.6 SAU khôi phục (Full + Evidence / Pedigree / VEX)',
        'cyclonedx-vex': 'CycloneDX VEX rời (*.vex.cdx.json cho Trivy)',
        openvex: 'OpenVEX v0.2.0 (*.openvex.json cho Grype)',
        'osv-toml': 'OSV-Scanner TOML (osv-scanner.toml)',
        sarif: 'SARIF 2.1.0 (GitHub Security / CI)',
        audit: 'Kiểm định HTML',
        json: 'Báo cáo Multi-Scanner & Advisory JSON',
        csv: 'Advisory CSV',
        review: 'Bằng chứng và lịch sử JSON',
      }).map(([id, label]) => btn(label, 'live-export', id)).join('')}</div>`),
      'live-sample': () => localDownload('/api/v1/sample', 'studio-sample.cdx.json'),
      'live-benchmark-export': () => {
        const url = URL.createObjectURL(new Blob([JSON.stringify(benchmark, null, 2)], {type: 'application/json'}));
        localDownload(url, 'sbom-studio-pilot.json');
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      },
    };

    document.addEventListener('click', async event => {
      const button = event.target.closest('[data-action]');
      if (event.target.closest('.skip')) {
        event.preventDefault();
        main.focus();
      }
      try {
        if (button && Object.hasOwn(actions, button.dataset.action)) await actions[button.dataset.action](button.dataset.value);
      } catch (err) {
        notify(err.message);
      }
      if (event.target.closest('#menu-toggle')) toggleMenu(!document.body.classList.contains('menu-open'));
      if (event.target.closest('.rail a')) toggleMenu(false);
    });

    document.addEventListener('change', async event => {
      const input = event.target;
      if (input.name === 'live-target') {
        target = input.value;
        render();
        if (baJsonOpen && route() === 'before-after') {
          try {
            await loadSbomDiff();
            render();
          } catch (err) {
            notify(err.message);
          }
        }
        document.querySelector('[name=live-target]')?.focus();
      }
      if (['mode', 'workflow'].includes(input.name) && input.form?.dataset.formLive === 'analysis') {
        syncInputs(input.form);
        if (input.name === 'mode' && input.value === 'sbom-only') {
          jarUploadPreview = null;
          renderUploadJarPreview();
        }
      }
      if (input.name === 'jar' && input.type === 'file' && input.form?.dataset.formLive === 'analysis') {
        previewUploadJar(input.files?.[0] || null);
      }
    });

    document.addEventListener('input', event => {
      if (event.target.name === 'jar-tree-search') {
        jarSearch = event.target.value;
        const list = document.querySelector('#jar-tree-list');
        const cached = row && jarTreeCache[row.id];
        if (list && cached?.tree) {
          list.innerHTML = renderJarTreeList(cached.tree, jarExpanded, jarSelectedPath, {filter: jarFilter, query: jarSearch, trie: cached.trie});
        }
        return;
      }
      if (event.target.name !== 'live-search') return;
      const container = event.target.closest('[data-live-filter]');
      const query = event.target.value.trim().toLowerCase();
      const rows = [...container.querySelectorAll('tbody tr')];
      rows.forEach(row => { row.hidden = !row.textContent.toLowerCase().includes(query); });
      container.querySelector('[data-no-match]').hidden = rows.some(row => !row.hidden);
    });

    document.addEventListener('submit', async event => {
      const form = event.target;
      const action = form.dataset.formLive;
      if (!action) return;
      event.preventDefault();
      const fields = new FormData(form);
      const submit = event.submitter;
      if (submit) submit.disabled = true;
      try {
        if (action === 'name') {
          const id = form.dataset.id;
          const item = await post(id ? '/projects/' + id + '/releases' : '/projects', {name: fields.get('name')});
          await refresh();
          if (id) selectedRelease = item.id;
          if (!id) {
            editName(item.id);
            return;
          }
          go('new');
        } else if (action === 'analysis') {
          const scannerInputs = [...form.querySelectorAll('input[name=scanner_opt]')];
          if (scannerInputs.length) {
            const chosenScanners = scannerInputs.filter(el => el.checked).map(el => el.value);
            fields.delete('scanner_opt');
            fields.set('scanners', chosenScanners.join(',') || 'osv');
          }
          const result = await post('/analyses', fields);
          jarUploadPreview = null;
          await refresh();
          await openAnalysis(result.id);
        } else if (action === 'review') {
          const tracking = ++generation;
          await post('/analyses/' + row.id + '/review', {
            revision: row.revision, proposal: form.dataset.id, action: submit.value,
            candidate: fields.get('candidate') === '' ? null : Number(fields.get('candidate')),
            version: fields.get('version'), note: fields.get('note'), evidence: fields.get('evidence'),
          });
          row.status = 'queued';
          render();
          watch(tracking);
        } else if (action === 'compare') {
          comparison = await request('/compare?' + new URLSearchParams(fields));
          render();
        } else if (action === 'benchmark') {
          benchmark = await request('/research?' + new URLSearchParams(fields));
          render();
        }
      } catch (err) {
        const error = form.querySelector('[data-error]');
        error.textContent = err.message;
        error.hidden = false;
      } finally {
        if (submit) submit.disabled = false;
      }
    });

    window.addEventListener('hashchange', () => render(true));
    try {
      await refresh();
      const selection = localStorage.getItem('sbom-studio-live-selection');
      const saved = workspace.analyses.find(a => a.id === selection) || workspace.analyses[0];
      if (saved) await openAnalysis(saved.id, route());
      else render();
    } catch (err) {
      render();
      notify(err.message);
    }
    return true;
  },
};
