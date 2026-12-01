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
    let timer;
    let generation = 0;
    const stages = {queued: 'Đang chờ', running: 'Đang phân tích', complete: 'Hoàn tất', failed: 'Lỗi'};
    const accent = {
      'Newly detected': 'green', 'Potential false alert': 'amber', Uncertain: 'amber',
      Unassessed: 'neutral', Unchanged: 'neutral', 'All candidates affected': '',
    };
    const issues = {
      SCHEMA: 'Schema', MISSING_VERSION: 'Thiếu version', INEXACT_VERSION: 'Version không chính xác',
      MISSING_PURL: 'Thiếu PURL', PURL_CONFLICT: 'Mâu thuẫn PURL', INVALID_PURL: 'PURL không hợp lệ',
      DUPLICATE_REF: 'Trùng bom-ref', DUPLICATE_COMPONENT: 'Component trùng',
      UNSUPPORTED_ECOSYSTEM: 'Ngoài phạm vi Maven', UNSUPPORTED_FORMAT: 'Định dạng không hỗ trợ',
      UNRESOLVED_REF: 'Cạnh chưa phân giải', DEPENDENCIES_UNKNOWN: 'Phụ thuộc chưa khai báo',
      REGISTRY_ABSENT: 'Không có trên Maven Central', REGISTRY_UNAVAILABLE: 'Chưa xác minh registry',
      ARTIFACT_CONFLICT: 'Mâu thuẫn với JAR', ENGINE_UNAVAILABLE: 'Trạng thái fingerprint',
      INVALID_JAR: 'JAR không hợp lệ',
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
      return btn('↓ Xuất báo cáo', 'live-exports') + link('+ Phân tích mới', 'new', 'button primary');
    }

    function countReady(items) {
      return items.filter(c => c.ready).length;
    }

    function clip(value, length = 12) {
      return value ? escape(value.slice(0, length)) + '…' : 'Chưa cấu hình';
    }

    function overview() {
      const unavailable = available('Tổng quan SBOM', link('+ Phân tích mới', 'new', 'button primary'));
      if (unavailable) return unavailable;
      const {audit, baseline, variants, impact, scan_error: scanError, proposals} = row.payload;
      const items = variants[target].components;
      const score = impact[target];
      const ready = countReady(items);
      const filename = Object.values(row.config.inputs).map(file => file.name).join(' + ');
      const totals = table(['Chỉ số', 'SBOM gốc', 'Phiên bản đang xem'], [
        ['Đủ tọa độ để quét', baseline ? countReady(audit.components) : '—', ready],
        ['Đã quét bằng OSV', score.assessed.before ?? '—', score.assessed.after],
        ['Cặp component–advisory', baseline && !scanError ? score.totals.before : '—', scanError ? '—' : score.totals.after],
        ['Phiên bản nhập nhằng', '—', score.candidates.length],
      ]);
      const waiting = proposals.filter(p => !row.decisions[p.id] || row.decisions[p.id].action === 'defer');
      return pageHead('Tổng quan SBOM', context(), overhead()) +
        `<section class="hero"><div><div class="hero-kicker">Phân tích hiện tại</div><h2>${escape(filename)}</h2>
        <p>${modes[row.config.mode][0]} · ${row.config.workflow === 'audit' ? 'Chỉ kiểm định' : 'Kiểm định và khôi phục'} · Revision ${row.revision}</p></div>${link('Mở SBOM Audit →', 'audit')}</section>
        <div class="grid metrics">${metric('▤','Component',items.length,baseline ? `${audit.components.length} trong SBOM gốc` : 'Inventory từ JAR')}
        ${metric('✓','Đủ dữ liệu để quét',items.length ? Math.round(ready / items.length * 100) + '%' : '—', `${ready}/${items.length} component`, 'green')}
        ${metric('◇','Chưa đánh giá đủ',items.length - score.assessed.after,'Thiếu tọa độ hoặc chưa có kết quả OSV','amber')}
        ${metric('↑','Phát hiện advisory',scanError ? '—' : score.totals.after,'Cặp component–advisory','red')}</div>
        <div class="grid two">${card('Tác động của khôi phục', `Snapshot OSV Maven · ${clip(row.config.snapshot?.sha256)}`,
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
      const engineOptions = Object.entries(engineNames).map(([id, label]) => [id, label + (config.engines[id] ? '' : ' · Chưa cài')]);
      return pageHead('Phân tích mới', 'Tải CycloneDX JSON hoặc Java JAR vào workspace cục bộ.') +
        `<form data-form-live="analysis" class="stack">
        ${card('Release', '', `<label class="field"><span class="field-label">Project và release</span>${select('release', options, selectedRelease || row?.release)}</label>`,
          link('Quản lý release', 'projects', 'text-link'))}
        ${card('Đầu vào', '', `<fieldset><legend>Chế độ phân tích</legend><div class="choice-grid">${Object.entries(modes).map(([id,[label, detail]]) =>
          `<label class="choice"><input type="radio" name="mode" value="${id}" ${id === 'sbom-only' ? 'checked' : ''}><span><strong>${label}</strong><small>${detail}</small></span></label>`).join('')}</div></fieldset>
          <div class="form-grid section-gap"><label class="field" data-file="sbom"><span class="field-label">SBOM CycloneDX</span><input type="file" name="sbom" accept=".json"></label>
          <label class="field" data-file="jar"><span class="field-label">Java artifact</span><input type="file" name="jar" accept=".jar"></label></div>`, btn('Tải bộ mẫu CycloneDX', 'live-sample'))}
        ${card('Cấu hình', '', `<div class="form-grid"><label class="field"><span class="field-label">Phạm vi</span>
          ${select('workflow', [['recover','Kiểm định và khôi phục'],['audit','Chỉ kiểm định']],'recover')}</label>
          <label class="field" data-option="engine"><span class="field-label">Core JAR</span>${select('engine', engineOptions,'raw')}</label>
          <label class="field" data-option="policy"><span class="field-label">Áp dụng đề xuất</span>${select('policy', [['review','Duyệt thủ công'],['auto','Tự động với bằng chứng mạnh']],'review')}</label>
          <label class="field"><span><input type="checkbox" name="registry" value="true"> Kiểm tra Maven Central</span><small class="muted">Gửi tọa độ package đến Maven Central để xác minh.</small></label></div>`)}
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
      const rows = row.payload.proposals.map(p => [
        `<strong>${escape(p.name)}</strong><span class="subline">${escape(p.reason)}</span>`, escape(p.previous || '—'),
        p.default ? escape(p.default.version) : status(`${p.candidates.length} ứng viên`, 'amber'),
        p.default ? status(p.default.confidence === 'high' ? 'Cao' : 'Trung bình', p.default.confidence === 'high' ? 'green' : 'amber') : '—',
        status(row.decisions[p.id]?.action || 'Đang chờ', 'neutral'), btn('Mở đề xuất', 'live-evidence', p.id, 'concise'),
      ]);
      return pageHead('Khôi phục SBOM', context(), btn('↓ Xuất báo cáo', 'live-exports')) +
        card('Đề xuất khôi phục', row.payload.runtime ? escape(row.payload.runtime.reference) + ' · ' + row.payload.runtime.size + ' tham chiếu' : '',
          filterable(['Component','Ban đầu','Đề xuất','Tin cậy','Quyết định',''], rows,'Chưa có đề xuất.')) +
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
      showDialog(p.name, `<p class="callout">${escape(p.reason)}</p>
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
      const {impact, scan_error: error} = row.payload;
      const details = impact[target];
      const rows = [...details.findings, ...details.candidates].map(item => [
        item.advisory ? `<strong>${escape(item.advisory.id)}</strong><span class="subline">${escape(item.advisory.title)}</span>` : '—', escape(item.name),
        item.advisory ? status(item.advisory.severity, severityColors[item.advisory.severity]) : '—', status(item.status, accent[item.status]),
        item.matrix ? item.matrix.map(m => escape(m.coordinate)).join('<br>') :
          escape(item.reason || `${item.before || '—'} → ${item.after || '—'}`),
        item.proposal ? btn('Ma trận', 'live-evidence', item.proposal, 'quiet concise') :
          item.advisory ? btn('Chi tiết', 'live-advisory', item.advisory.id + '/' + item.component, 'quiet concise') : '—',
      ]);
      const levels = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
      const severity = details.severity && !error ? card('Mức độ nghiêm trọng', 'Cặp component–advisory khớp theo phiên bản',
        table(['Mức độ', 'SBOM gốc', 'Phiên bản đang xem'], levels.map(level => [
          status(level, severityColors[level]), row.payload.baseline ? details.severity.before[level] || 0 : '—',
          details.severity.after[level] || 0,
        ]))) : '';
      return pageHead('Tác động lỗ hổng', context(), choice() + btn('↓ Xuất báo cáo', 'live-exports')) +
        (error ? `<p class="callout warning card-head">${escape(error)}</p>` : '') +
        `<div class="grid metrics">${metric('⇤','Phát hiện SBOM gốc',error ? '—' : details.totals.before ?? '—','Cặp component–advisory')}
        ${metric('⇥','Phát hiện theo revision',error ? '—' : details.totals.after,'Cặp component–advisory','green')}
        ${metric('+','Mới phát hiện',details.findings.filter(f => f.status === 'Newly detected').length,'Cần đối chiếu bằng chứng','amber')}
        ${metric('◇','Đã quét bằng OSV',details.assessed.after,'Component có kết quả OSV','green')}</div>` +
        card('Kết quả đối chiếu', row.payload.baseline ? '' : 'Inventory từ JAR · Chưa có SBOM gốc',
          filterable(['Advisory','Component','Mức độ','Trạng thái','Phiên bản / lý do',''],rows,'Chưa có advisory khớp trong snapshot đã quét.')) +
        (severity ? `<div class="section-gap">${severity}</div>` : '');
    }

    function evaluatedFindings() {
      return row.payload.impact[target].findings.filter(f => f.advisory && ['Newly detected','Unchanged','No baseline'].includes(f.status));
    }

    function advisory(value) {
      const [id, component] = value.split('/');
      const found = row.payload.impact[target].findings.find(f => f.advisory?.id === id && f.component === component);
      const a = found.advisory;
      showDialog(id, `<p>${escape(a.title)}</p><dl class="dl"><dt>Component</dt><dd>${escape(found.name)}</dd>
        <dt>Trạng thái theo version</dt><dd>${escape(found.status)}</dd><dt>Bằng chứng mã</dt><dd>Chưa đánh giá cho advisory này</dd>
        <dt>Bản vá trong advisory</dt><dd>${escape(a.fixed.join(', ') || 'Chưa có')}</dd><dt>Reachability</dt><dd>Chưa phân tích</dd>
        <dt>Khả năng khai thác</dt><dd>Chưa kết luận</dd></dl><div class="actions">${a.links.map(url => `<a class="button" href="${escape(url)}" target="_blank" rel="noopener noreferrer">Mở nguồn advisory</a>`).join('')}</div>`);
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
      return pageHead('Hướng xử lý', context(), choice()) + `<div class="stack">${hits.length ? hits.map(f => {
        const path = pathTo(f.component);
        return card(escape(f.name), escape(f.advisory.id), `<dl class="dl"><dt>Phiên bản trong revision</dt><dd>${escape(f.after || '—')}</dd>
        <dt>Mốc vá trong advisory</dt><dd>${escape(f.advisory.fixed.join(', ') || 'Chưa có dữ liệu')}</dd><dt>Đường dẫn</dt><dd>${path.length ? path.map(escape).join(' → ') : 'Chưa xác định'}</dd>
        <dt>Tương thích nâng cấp</dt><dd>Chưa xác minh</dd></dl>`, btn('Chi tiết advisory', 'live-advisory', f.advisory.id + '/' + f.component));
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

    function research() {
      const methods = [...Object.entries(engineNames), ['exact','Containment đầy đủ']];
      return pageHead('Research Lab', 'Chấm lại dữ liệu nghiên cứu có nhãn của pilot.') +
        `<div class="stack">${card('Cấu hình thí nghiệm', '', `<form data-form-live="benchmark" class="form-row"><div class="form-grid">
        <label class="field"><span class="field-label">Phương pháp</span>${select('method', methods, benchmark?.methods[0].id || 'jnorm')}</label>
        <label class="field"><span class="field-label">Baseline</span>${select('baseline', methods, benchmark?.methods[1].id || 'exact')}</label></div>
        <p class="callout warning" data-error role="alert" hidden></p><div><button class="button primary">Chấm lại pilot</button></div></form>`)}
        ${card('Kết quả từ dữ liệu pilot', benchmark ? `${benchmark.samples} mẫu · ${benchmark.scored} nhãn lỗ hổng dùng được` :
          'Chọn hai phương pháp để chấm lại kết quả đã ghi.', benchmark ? table(['Phương pháp','Precision','Recall','F1','Version accuracy','Ca sai'],
          benchmark.methods.map(m => [escape(engineNames[m.id] || 'Containment đầy đủ'), ...[m.precision,m.recall,m.f1,m.version_accuracy]
            .map(score => score === null ? '—' : score.toFixed(3)), m.errors.length])) +
          `<p class="chart-foot">${escape(benchmark.limitations)}</p>` : '<p class="empty">Chưa có lượt chấm.</p>',
          benchmark ? btn('↓ Xuất kết quả JSON','live-benchmark-export') : '')}</div>`;
    }

    function settings() {
      return pageHead('Settings', 'Các tài nguyên đã cấu hình cho dịch vụ phân tích.') +
        `<div class="stack">${card('Nguồn dữ liệu','',`<dl class="dl"><dt>Snapshot Maven</dt><dd><code>${escape(config.snapshot?.sha256 || 'Chưa cài')}</code></dd>
        <dt>Hash byte</dt><dd>${config.engines.raw ? 'Đã cấu hình' : 'Chưa cài'}</dd><dt>jNorm</dt><dd>${config.engines.jnorm ? 'Đã cấu hình' : 'Chưa cài'}</dd>
        <dt>Registry mặc định</dt><dd>Tuỳ chọn theo lượt phân tích</dd></dl>`)}</div>`;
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
      footer.innerHTML = '<i></i> Dịch vụ cục bộ';
      document.querySelector('.topbar-end .pill').innerHTML = '<span class="dot"></span> Kho cục bộ';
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
      document.body.append(anchor);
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
      'live-exports': () => showDialog('Xuất báo cáo', `<div class="form-row">${Object.entries({
        cyclonedx: 'CycloneDX · Đã duyệt', audit: 'Kiểm định HTML', json: 'Advisory JSON', csv: 'Advisory CSV', review: 'Bằng chứng và lịch sử JSON',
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
