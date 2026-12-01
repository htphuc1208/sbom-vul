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
    let activeSuiteId = 'heldout-e2e';
    let activeScanner = 'trivy';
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
      SINGLETON: 'Chốt 1 bản',
      ADVISORY_EQUIVALENT: 'Tương đương advisory',
      ADVISORY_AMBIGUOUS: 'Nhập nhằng advisory',
      UNASSESSED: 'Chưa phân lớp',
    };
    const vexLabels = {
      affected: 'Affected (Có lỗi)',
      resolved_with_pedigree: 'Backport đã vá',
      not_affected: 'Not Affected (Sạch)',
      resolved: 'Đã vá',
      in_triage: 'In Triage (Cần rà soát)',
    };
    const policyLabels = {
      P4_representative_vex: 'P4 · Đại diện + Bằng chứng + VEX (Khuyên dùng)',
      P3_representative_pedigree: 'P3 · Đại diện + Pedigree (không VEX ngoài)',
      P2_multi_version: 'P2 · Liệt kê nhiều bản theo lớp tương đương',
      P1_conservative: 'P1 · Phiên bản bảo thủ nhất (không VEX)',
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
      localStorage.setItem('sbom-studio-live-selection', id);
      go(page);
      watch(tracking);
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
      const traces = [];
      if (outer.is_shaded_build) traces.push(status('Maven Shade', 'neutral'));
      if (outer.is_minimized_build) traces.push(status('minimizeJar', 'amber'));
      if (outer.is_spring_boot) traces.push(status('Spring Boot', 'neutral'));
      if (outer.relocations?.length) traces.push(status(`${outer.relocations.length} quy tắc relocate`, 'neutral'));
      return card(
        'Danh tính gói phân phối ngoài (metadata.component)',
        outer.gav ? `${outer.tier === 'intrinsic' ? 'Dấu vết nội tại JAR' : 'Tra checksum'} · Tin cậy: ${outer.confidence}` : 'Chưa chốt GAV gói ngoài',
        `<dl class="dl">
          <dt>GAV nhận diện</dt><dd><code>${escape(outer.gav || 'Không xác định')}</code></dd>
          <dt>Cơ sở</dt><dd>${escape(outer.reason || 'Không đủ metadata gói ngoài')}</dd>
          <dt>Dấu vết build</dt><dd>${traces.length ? traces.join(' ') : 'JAR chuẩn'}</dd>
          <dt>SHA-256</dt><dd><code>${clip(outer.digests?.sha256, 20)}</code></dd>
        </dl>`
      );
    }

    function overview() {
      const unavailable = available('Tổng quan SBOM', link('+ Phân tích mới', 'new', 'button primary'));
      if (unavailable) return unavailable;
      const {audit, baseline, variants, impact, scan_error: scanError, proposals, outer_identity: outer, vex_evidence: vex = [], emission_policy: ep} = row.payload;
      const items = variants[target].components;
      const score = impact[target];
      const ready = countReady(items);
      const filename = Object.values(row.config.inputs).map(file => file.name).join(' + ');
      const eqReady = proposals.filter(p => ['SINGLETON', 'ADVISORY_EQUIVALENT'].includes(p.advisory_equivalence)).length;
      const totals = table(['Chỉ số', 'SBOM gốc', 'Phiên bản đang xem'], [
        ['Đủ tọa độ để quét', baseline ? countReady(audit.components) : '—', ready],
        ['Đã quét bằng OSV', score.assessed.before ?? '—', score.assessed.after],
        ['Cặp component–advisory', baseline && !scanError ? score.totals.before : '—', scanError ? '—' : score.totals.after],
        ['Đề xuất tương đương advisory', '—', proposals.length ? `${eqReady}/${proposals.length}` : '—'],
        ['Bằng chứng VEX mức method', '—', vex.length],
      ]);
      const waiting = proposals.filter(p => !row.decisions[p.id] || row.decisions[p.id].action === 'defer');
      return pageHead('Tổng quan SBOM', context(), overhead()) +
        `<section class="hero"><div><div class="hero-kicker">Phân tích hiện tại · ${escape(ep || 'P4_representative_vex')}</div><h2>${escape(filename)}</h2>
        <p>${modes[row.config.mode][0]} · ${row.config.workflow === 'audit' ? 'Chỉ kiểm định' : 'Kiểm định và khôi phục'} · Revision ${row.revision}</p></div>${link('Mở SBOM Audit →', 'audit')}</section>
        <div class="grid metrics">${metric('▤','Component',items.length,baseline ? `${audit.components.length} trong SBOM gốc` : 'Inventory từ JAR')}
        ${metric('✓','Đủ dữ liệu để quét',items.length ? Math.round(ready / items.length * 100) + '%' : '—', `${ready}/${items.length} component`, 'green')}
        ${metric('◈','Bằng chứng Method-VEX',vex.length, vex.filter(v => ['resolved_with_pedigree','not_affected'].includes(v.state)).length + ' ca sạch / backport', 'green')}
        ${metric('↑','Phát hiện advisory',scanError ? '—' : score.totals.after,'Cặp component–advisory','red')}</div>
        ${outer ? `<div class="section-gap">${outerCard(outer)}</div>` : ''}
        <div class="grid two section-gap">${card('Tác động của khôi phục', `Snapshot OSV Maven · ${clip(row.config.snapshot?.sha256)}`,
          (scanError ? `<p class="callout warning">${escape(scanError)}</p>` : '') + totals, choice())}
        ${card('Hàng đợi kiểm duyệt', `${waiting.length} đề xuất cần xem xét`,
          waiting.slice(0, 5).map(p => rowDetail(escape(p.name), escape(p.reason), btn('Bằng chứng', 'live-evidence', p.id, 'quiet concise'))).join('') ||
          '<p class="empty">Chưa có đề xuất cần xem xét.</p>', link('Recovery →', 'recovery', 'text-link'))}</div>`;
    }

    function projects() {
      return pageHead('Projects', 'Quản lý project và release trong workspace.', btn('+ Project', 'live-project', '', 'primary')) +
        `<div class="stack">${workspace.projects.length ? workspace.projects.map(p => {
          const releases = workspace.releases.filter(r => r.project === p.id);
          const rows = releases.map(r => {
            const last = workspace.analyses.find(a => a.release === r.id);
            return [escape(r.name), last ? status(stages[last.status], 'neutral') : '—',
              (last ? btn('Mở phân tích', 'live-open', last.id, 'quiet concise') : '') + btn('+ Phân tích', 'live-new-for', r.id, 'quiet concise')];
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
      const refs = config.references || {};
      const allEngines = {norm: 'Pure-Python Norm (Không cần Docker)', ...engineNames};
      const engineOptions = Object.entries(allEngines).map(([id, label]) => [
        id, label + (config.engines[id] ? ` · ${refs[id]?.count || 0} JAR` : ' · Chưa cài')
      ]);
      const defaultEngine = config.engines.norm ? 'norm' : 'raw';
      const policyOptions = Object.entries(policyLabels);
      const sc = config.scanners || {osv: true, trivy: false, grype: false};
      const scannerChecks = [['osv', 'OSV-Scanner'], ['trivy', 'Trivy (CycloneDX VEX)'], ['grype', 'Grype (OpenVEX)']].map(
        ([id, label]) => `<label><input type="checkbox" name="scanner_opt" value="${id}" ${sc[id] ? 'checked' : 'disabled'}> ${escape(label)}${sc[id] ? '' : ' (Chưa cài)'}</label>`
      ).join('');
      return pageHead('Phân tích mới', 'Tải CycloneDX JSON hoặc Java JAR vào workspace cục bộ.') +
        `<form data-form-live="analysis" class="stack">
        ${card('Release', '', `<label class="field"><span class="field-label">Project và release</span>${select('release', options, selectedRelease || row?.release)}</label>`,
          link('Quản lý release', 'projects', 'text-link'))}
        ${card('Đầu vào', '', `<fieldset><legend>Chế độ phân tích</legend><div class="choice-grid">${Object.entries(modes).map(([id,[label, detail]]) =>
          `<label class="choice"><input type="radio" name="mode" value="${id}" ${id === 'artifact-only' ? 'checked' : ''}><span><strong>${label}</strong><small>${detail}</small></span></label>`).join('')}</div></fieldset>
          <div class="form-grid section-gap"><label class="field" data-file="sbom"><span class="field-label">SBOM CycloneDX</span><input type="file" name="sbom" accept=".json"></label>
          <label class="field" data-file="jar"><span class="field-label">Java artifact</span><input type="file" name="jar" accept=".jar"></label></div>`, btn('Tải bộ mẫu CycloneDX', 'live-sample'))}
        ${card('Cấu hình khôi phục & Quét lỗ hổng', '', `<div class="form-grid">
          <label class="field"><span class="field-label">Phạm vi</span>${select('workflow', [['recover','Kiểm định và khôi phục'],['audit','Chỉ kiểm định']],'recover')}</label>
          <label class="field" data-option="engine"><span class="field-label">Core JAR (Per-GA + origin5)</span>${select('engine', engineOptions, defaultEngine)}</label>
          <label class="field" data-option="policy"><span class="field-label">Áp dụng đề xuất</span>${select('policy', [['review','Duyệt thủ công'],['auto','Tự động với bằng chứng mạnh']],'auto')}</label>
          <label class="field"><span class="field-label">Chính sách xuất SBOM / VEX</span>${select('emission_policy', policyOptions, 'P4_representative_vex')}</label>
          <div class="field"><span class="field-label">Scanner đánh giá end-to-end</span><div class="check-row">${scannerChecks}</div></div>
          <label class="field"><span><input type="checkbox" name="registry" value="true"> Kiểm tra Maven Central (Tier B)</span><small class="muted">Tra xác minh tọa độ / SHA-1 trên Maven Central.</small></label></div>`)}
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
        status(row.decisions[p.id]?.action || 'Đang chờ', 'neutral'),
        btn('Mở đề xuất', 'live-evidence', p.id, 'concise'),
      ]);
      const vexRows = vex.map(v => [
        `<strong>${escape(v.cve)}</strong><span class="subline">${escape(v.osv_id)}</span>`,
        `<code>${escape(v.ga)}</code>`,
        status(vexLabels[v.state] || v.state, accent[v.state] || 'neutral'),
        status(v.reachability || '—', v.reachability === 'UNREACHABLE_STATIC' ? 'amber' : (v.reachability ? 'red' : 'neutral')),
        `${v.vuln_votes} lỗi / ${v.fixed_votes} vá` + (v.weak_vuln_votes ? ` (+${v.weak_vuln_votes} thiếu hook)` : ''),
        escape(v.detail) + (v.call_chain?.length ? `<span class="subline">${escape(v.call_chain.slice(0, 5).join(' → '))}</span>` : ''),
      ]);
      return pageHead('Khôi phục SBOM', context(), btn('↓ Xuất SBOM / VEX', 'live-exports')) +
        (outer ? `<div class="section-gap">${outerCard(outer)}</div>` : '') +
        `<div class="section-gap">${card('Đề xuất khôi phục (Per-GA Scoped + origin5)',
          runtime ? `${escape(runtime.reference)} · ${runtime.size} JAR tham chiếu` : '',
          filterable(['Component','Ban đầu','Đề xuất','Lớp tương đương Advisory','Quyết định',''], rows,'Chưa có đề xuất.'))}</div>` +
        `<div class="section-gap">${card('Bằng chứng lỗ hổng mức Method & Reachability (Nguồn sinh VEX)',
          'Đối chiếu thân method bytecode (chuẩn hóa) kèm đồ thị gọi hàm tĩnh',
          vexRows.length ? table(['CVE','Thư viện','Trạng thái VEX','Reachability','Phiếu method','Chi tiết'], vexRows) : '<p class="empty">Chưa có chữ ký method khớp với các thành phần trong JAR này.</p>')}</div>` +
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
      showDialog(p.name, `<p class="callout">${escape(p.reason)} · Lớp tương đương: <strong>${escape(eqLabels[p.advisory_equivalence] || p.advisory_equivalence || '—')}</strong></p>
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
      const {impact, scan_error: error, multi_scanner: msAll = {}, vex_evidence: vex = [], emission_policy: ep} = row.payload;
      const details = impact[target];
      const ms = msAll[target] || {};
      const msRows = Object.entries(ms).map(([name, info]) => {
        if (!info.available || info.error) {
          return [`<strong>${escape(name.toUpperCase())}</strong>`, '—', '—', '—', '—', status(info.error || 'Chưa cài', 'neutral')];
        }
        return [
          `<strong>${escape(name.toUpperCase())}</strong>`,
          `<code>${escape(info.vex_mechanism)}</code>`,
          String(info.no_vex_count),
          status(String(info.with_vex_confirmed), info.with_vex_confirmed ? 'red' : 'green'),
          status(String(info.with_vex_in_triage), info.with_vex_in_triage ? 'amber' : 'neutral'),
          info.suppressed_by_vex?.length ? status(info.suppressed_by_vex.join(', '), 'green') : '—',
        ];
      });

      const vexByCve = Object.fromEntries(vex.map(v => [v.cve, v]));
      const rows = [...details.findings, ...details.candidates].map(item => {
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
      return pageHead('Tác động lỗ hổng', context(), choice() + btn('↓ Xuất SBOM / VEX', 'live-exports')) +
        (error ? `<p class="callout warning card-head">${escape(error)}</p>` : '') +
        `<div class="grid metrics">${metric('⇤','Phát hiện SBOM gốc',error ? '—' : details.totals.before ?? '—','Cặp component–advisory')}
        ${metric('⇥','Phát hiện theo tọa độ',error ? '—' : details.totals.after,'Chưa áp VEX','amber')}
        ${metric('✓','Đã loại FP nhờ VEX',vex.filter(v => ['resolved_with_pedigree','not_affected'].includes(v.state)).length,'Xác minh ở mức method','green')}
        ${metric('◇','Chính sách xuất',escape((ep || 'P4').split('_')[0]),escape(ep || 'P4_representative_vex'),'green')}</div>` +
        (msRows.length ? `<div class="section-gap">${card('Đối chiếu End-to-End qua Scanner thật (Trước / Sau VEX)',
          'Chạy trực tiếp trên file CycloneDX 1.6 + companion VEX vừa sinh ra',
          table(['Scanner','Cơ chế VEX','Chưa áp VEX','Khẳng định (Sau VEX)','In-Triage','Đã lọc nhờ VEX'], msRows))}</div>` : '') +
        `<div class="section-gap">${card('Chi tiết advisory & Bằng chứng mức Method', row.payload.baseline ? '' : 'Inventory từ JAR · Chưa có SBOM gốc',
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
        table(['Release','Thời điểm','Trạng thái',''],records.map(({a, name}) => [escape(name), formatTime(a.created),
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
          ${metric('⇄','Quan hệ đủ',`${sq.full_edge_correct?.Ours_scoped_origin5 ?? 0}/${sq.embedded_queries}`,`Greedy: ${sq.full_edge_correct?.B3_greedy_origin5 ?? 0}/${sq.embedded_queries}`,'green')}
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
      return pageHead('Settings', 'Các tài nguyên đã cấu hình cho dịch vụ phân tích SBOM Studio v2.') +
        `<div class="stack">${card('Tài nguyên cục bộ & Scanners','',`<dl class="dl">
        <dt>Snapshot OSV Maven</dt><dd><code>${escape(config.snapshot?.sha256 || 'Chưa cài')}</code></dd>
        <dt>OSV-Scanner</dt><dd>${sc.osv ? status('Sẵn sàng (Offline)', 'green') : status('Chưa cài', 'amber')}</dd>
        <dt>Trivy (CycloneDX VEX)</dt><dd>${sc.trivy ? status('Sẵn sàng (Offline DB)', 'green') : status('Chưa cài', 'amber')}</dd>
        <dt>Grype (OpenVEX)</dt><dd>${sc.grype ? status('Sẵn sàng (Offline DB)', 'green') : status('Chưa cài', 'amber')}</dd>
        <dt>Kho Pure-Python Norm (Zero Docker)</dt><dd>${refs.norm?.available ? `${escape(refs.norm.id)} · <strong>${refs.norm.count}</strong> JAR tham chiếu` : 'Chưa cài'}</dd>
        <dt>Kho Hash byte (raw)</dt><dd>${refs.raw?.available ? `${escape(refs.raw.id)} · <strong>${refs.raw.count}</strong> JAR tham chiếu` : 'Chưa cài'}</dd>
        <dt>Kho jNorm</dt><dd>${refs.jnorm?.available ? `${escape(refs.jnorm.id)} · <strong>${refs.jnorm.count}</strong> JAR tham chiếu` : 'Chưa cài'}</dd>
        <dt>Chữ ký Method-VEX</dt><dd><strong>${config.method_forms || 0}</strong> CVE có bằng chứng bytecode mức method</dd>
        </dl>`)}</div>`;
    }

    const views = {overview, projects, new: newAnalysis, audit, recovery, vulnerabilities, dependencies, remediation, history, lab: research, settings};

    function syncInputs(form) {
      const mode = form.elements.mode.value;
      const auditOption = form.elements.workflow.querySelector('[value=audit]');
      auditOption.disabled = mode === 'artifact-only';
      if (auditOption.disabled && form.elements.workflow.value === 'audit') form.elements.workflow.value = 'recover';
      const justAudit = form.elements.workflow.value === 'audit';
      const sbom = form.elements.sbom;
      const jar = form.elements.jar;
      sbom.disabled = sbom.closest('label').hidden = mode === 'artifact-only';
      jar.disabled = jar.closest('label').hidden = mode === 'sbom-only';
      sbom.required = !sbom.disabled;
      jar.required = !jar.disabled;
      form.querySelector('[data-option=engine]').hidden = mode === 'sbom-only' || justAudit;
      form.querySelector('[data-option=policy]').hidden = justAudit;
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
      if (analysisForm) syncInputs(analysisForm);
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
      'live-new-for': id => { selectedRelease = id; go('new'); },
      'live-evidence': evidence,
      'live-advisory': advisory,
      'live-export': download,
      'live-suite': async id => { activeSuiteId = id; await loadSuite(id); render(); },
      'live-scanner': id => { activeScanner = id; render(); },
      'live-exports': () => showDialog('Xuất SBOM & VEX', `<div class="form-row">${Object.entries({
        cyclonedx: 'CycloneDX 1.6 (Full + Evidence / Pedigree / VEX)',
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

    document.addEventListener('change', event => {
      const input = event.target;
      if (input.name === 'live-target') {
        target = input.value;
        render();
        document.querySelector('[name=live-target]')?.focus();
      }
      if (['mode', 'workflow'].includes(input.name) && input.form?.dataset.formLive === 'analysis') syncInputs(input.form);
    });

    document.addEventListener('input', event => {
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
          const chosenScanners = [...form.querySelectorAll('input[name=scanner_opt]:checked')].map(el => el.value);
          fields.delete('scanner_opt');
          fields.set('scanners', chosenScanners.join(',') || 'osv');
          const result = await post('/analyses', fields);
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
