'use strict';

// SBOM Studio UI. It renders what the local service returns and never scores, matches or decides anything
// itself: the alert list, its groups and every count come from `view` in GET /api/v1/analyses/{id}.

(() => {
  const $ = selector => document.querySelector(selector);
  const main = $('#main');
  const dialog = $('#dialog');

  const ROUTES = [['new', 'Kiểm tra JAR', '+'], ['results', 'Kết quả', '✓'], ['runs', 'Lịch sử', '▤']];
  const ROUTE_NAMES = Object.fromEntries(ROUTES.map(([id, name]) => [id, name]));
  const TABS = {alerts: 'Cảnh báo', libraries: 'Thư viện', evidence: 'Bằng chứng kỹ thuật'};
  const SCANNER = {osv: 'OSV-Scanner', trivy: 'Trivy', grype: 'Grype', 'osv-snapshot': 'Dữ liệu OSV'};
  const SEVERITY = {Critical: ['Nghiêm trọng', 'red'], High: ['Cao', 'red'], Medium: ['Trung bình', 'amber'], Low: ['Thấp', 'neutral'], Unknown: ['Chưa rõ', 'neutral']};
  const RUN_STATUS = {queued: ['Đang chờ', 'neutral'], running: ['Đang kiểm tra', 'neutral'], failed: ['Lỗi', 'red']};
  const FILES = {
    'bom.cdx.json': ['SBOM', 'Danh sách thư viện, chuẩn CycloneDX 1.6'],
    'bom.vex.cdx.json': ['VEX cho Trivy', 'Để Trivy bỏ các cảnh báo đã xử lý'],
    'bom.openvex.json': ['VEX cho Grype', 'Trạng thái từng cảnh báo, chuẩn OpenVEX'],
    'osv-scanner.toml': ['Cấu hình cho OSV-Scanner', 'Để OSV-Scanner bỏ các cảnh báo đã xử lý'],
    'results.sarif': ['Báo cáo SARIF', 'Dùng cho GitHub Code Scanning'],
  };

  // Technical evidence view
  const VEX_STATE = {
    affected: ['Còn lỗi · affected', 'red'],
    resolved_with_pedigree: ['Đã vá ngược · resolved_with_pedigree', 'green'],
    not_affected: ['Không bị ảnh hưởng · not_affected', 'green'],
    resolved: ['Đã vá · resolved', 'green'],
    in_triage: ['Cần rà soát · in_triage', 'amber'],
  };
  const STAGE_STATUS = {ran: ['Đã chạy', 'green'], not_run: ['Chưa chạy', 'neutral'], run_error: ['Lỗi khi chạy', 'red']};
  const TARGET_STATUS = {
    target_present: ['Có cảnh báo', 'red'],
    target_absent: ['Không có cảnh báo', 'neutral'],
    not_run: ['Chưa chạy', 'neutral'],
    run_error: ['Lỗi khi chạy', 'red'],
  };
  const TARGET_VIEW = {
    preview: ['Bản nháp', 'C = B + VEX/config theo gợi ý của công cụ, chưa cần xác nhận'],
    approved: ['Đã xác nhận', 'C = B + VEX/config chỉ từ những gì bạn đã xác nhận'],
  };

  const state = {
    config: null,
    workspace: {projects: [], releases: [], analyses: []},
    row: null,
    status: null,
    evidence: null,
    evidenceKey: '',
    target: 'preview',
    verdict: '',
    component: '',
    scanner: '',
    selectedRelease: '',
    filter: {text: '', severity: '', hidden: false},
    open: new Set(),
    timer: 0,
    generation: 0,
  };

  // ------------------------------------------------------------------ helpers

  function esc(value) {
    return String(value ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'})[c]);
  }
  const pill = (text, tone = '') => `<span class="pill ${tone}">${esc(text)}</span>`;
  const mapped = (map, key) => map[key] ? pill(...map[key]) : pill(key || '—', 'neutral');
  const btn = (label, action, value = '', style = '') =>
    `<button class="button ${style}" type="button" data-action="${action}" data-value="${esc(value)}">${esc(label)}</button>`;
  const link = (label, href, style = 'button') => `<a class="${style}" href="${esc(href)}">${esc(label)}</a>`;
  const code = value => value === undefined || value === null || value === '' ? '<span class="muted">—</span>' : `<code>${esc(value)}</code>`;
  const short = (hash, n = 12) => hash ? String(hash).slice(0, n) : '';
  const list = items => items.length ? items.join('') : '<span class="muted">—</span>';

  function pageHead(title, summary, actions = '') {
    return `<div class="page-head"><div><h1>${esc(title)}</h1>${summary ? `<p>${summary}</p>` : ''}</div>${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;
  }
  function card(title, subtitle, content, trailing = '', extra = '') {
    return `<section class="card card-pad ${extra}"><header class="card-head"><div><h2>${title}</h2>${subtitle ? `<p>${subtitle}</p>` : ''}</div>${trailing}</header>${content}</section>`;
  }
  function table(headers, rows, empty = 'Không có dữ liệu.') {
    if (!rows.length) return `<p class="empty">${esc(empty)}</p>`;
    return `<div class="table-wrap"><table><thead><tr>${headers.map(h => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead><tbody>${
      rows.map(r => `<tr>${r.map(c => `<td>${c ?? ''}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  }
  function dl(pairs) {
    return `<dl class="dl">${pairs.filter(Boolean).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
  }
  function details(summary, content, open = false) {
    return `<details class="fold"${open ? ' open' : ''}><summary>${summary}</summary><div class="fold-body">${content}</div></details>`;
  }
  function formatTime(value) {
    if (!value) return '—';
    return new Intl.DateTimeFormat('vi-VN', {dateStyle: 'short', timeStyle: 'short'}).format(new Date(value));
  }
  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }
  const count = (n, word) => `${n} ${word}`;
  const joinWords = words => words.length < 2 ? words.join('') : `${words.slice(0, -1).join(', ')} và ${words.at(-1)}`;

  function notify(message, action = '') {
    const toast = $('#toast');
    toast.innerHTML = `<span>${esc(message)}</span>${action}`;
    toast.hidden = false;
    clearTimeout(notify.timer);
    notify.timer = setTimeout(() => { toast.hidden = true; }, action ? 9000 : 4500);
  }
  function showDialog(title, content) {
    dialog.innerHTML = `<header class="dialog-head"><h2 id="dialog-title">${esc(title)}</h2><button class="icon-button" type="button" data-action="close" aria-label="Đóng">×</button></header><div class="dialog-body">${content}</div>`;
    if (!dialog.open) dialog.showModal();
  }
  // A <details> that stays open when the page is drawn again.
  function row(key, summary, body, extra = '') {
    return `<details class="item ${extra}" data-key="${esc(key)}"${state.open.has(key) ? ' open' : ''}><summary>${summary}<span class="chevron" aria-hidden="true"></span></summary><div class="item-body">${body}</div></details>`;
  }
  const errorBox = '<p class="callout danger" data-error role="alert" hidden></p>';

  // ------------------------------------------------------------------ API

  async function request(path, options) {
    const response = await fetch('/api/v1' + path, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Yêu cầu không hợp lệ.');
    return data;
  }
  function post(path, body) {
    return request(path, body instanceof FormData ? {method: 'POST', body} :
      {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  }
  async function refreshWorkspace() {
    state.workspace = await request('/workspace');
  }
  const fileUrl = name => `/api/v1/analyses/${state.row.id}/evidence/files/${name.split('/').map(encodeURIComponent).join('/')}`;
  const busy = () => ['queued', 'running'].includes(state.row?.status);

  async function loadEvidence() {
    const current = state.row;
    if (!current || current.status !== 'complete') return;
    const key = `${current.id}:${current.revision}`;
    if (state.evidenceKey === key) return;
    state.evidence = await request(`/analyses/${current.id}/evidence`);
    state.evidenceKey = key;
    const verdicts = state.evidence.evaluation?.step3 || [];
    if (!verdicts.some(v => verdictKey(v) === state.verdict)) {
      const pick = verdicts.find(v => v.methods?.length && v.state !== 'in_triage') || verdicts.find(v => v.methods?.length) || verdicts[0];
      state.verdict = pick ? verdictKey(pick) : '';
      state.component = pick?.ga || '';
    }
  }

  async function openAnalysis(id, page = 'results') {
    const tracking = ++state.generation;
    clearTimeout(state.timer);
    const latest = await request('/analyses/' + id);
    if (tracking !== state.generation) return;
    if (state.row?.id !== id) {
      Object.assign(state, {verdict: '', component: '', scanner: '', target: 'preview', evidence: null, evidenceKey: '', status: null,
        filter: {text: '', severity: '', hidden: false}, open: new Set()});
    }
    state.row = latest;
    localStorage.setItem('sbom-studio-selection', id);
    await loadEvidence().catch(err => notify(err.message));
    if (page) go(page);
    watch(tracking);
  }

  // Polls the small status endpoint; the full result is fetched only when something finished.
  function watch(tracking) {
    if (!busy()) return;
    const id = state.row.id;
    state.timer = setTimeout(async () => {
      try {
        state.status = await request(`/analyses/${id}/status`);
        if (tracking !== state.generation) return;
        const finished = ['complete', 'failed'].includes(state.status.status);
        state.row.status = state.status.status;
        if (finished) {
          state.row = await request('/analyses/' + id);
          await refreshWorkspace();
          await loadEvidence();
          if (tracking !== state.generation) return;
          if (route().page !== 'new' && !dialog.open && !main.contains(document.activeElement?.closest('input, textarea'))) render();
          else if (route().page === 'results') renderKeepingInput();
        } else if (route().page === 'results' && !state.row.view) {
          const box = $('#progress');
          if (box) box.outerHTML = progressCard(); else render();
        }
        watch(tracking);
      } catch (err) {
        notify(err.message);
        if (tracking === state.generation) state.timer = setTimeout(() => watch(tracking), 3000);
      }
    }, 1000);
  }

  // ------------------------------------------------------------------ routing

  function route() {
    const [page, tab] = location.hash.slice(1).split('/');
    return {page: Object.hasOwn(ROUTE_NAMES, page) ? page : 'new', tab: Object.hasOwn(TABS, tab) ? tab : 'alerts'};
  }
  function go(target) {
    if (location.hash === '#' + target) render();
    else location.hash = target;
  }

  function render(focus = false) {
    const {page} = route();
    document.title = (page === 'results' && state.row ? fileName(state.row) : ROUTE_NAMES[page]) + ' · SBOM Studio';
    $('#navigation').innerHTML = ROUTES.map(([id, name, icon]) =>
      `<a class="nav-link" href="#${id}"${page === id ? ' aria-current="page"' : ''}><span class="nav-icon" aria-hidden="true">${icon}</span>${name}</a>`).join('');
    $('#scanner-status').innerHTML = scannerStatusLine();
    document.body.classList.remove('menu-open');
    if (dialog.open) dialog.close();
    main.innerHTML = VIEWS[page]();
    if (focus) {
      window.scrollTo(0, 0);
      main.focus();
    }
  }
  function renderKeepingInput() {
    const active = document.activeElement;
    const name = active?.name;
    const position = active?.selectionStart;
    render();
    const again = name && main.querySelector(`[name="${name}"]`);
    if (again) {
      again.focus();
      if (position !== null && position !== undefined) again.setSelectionRange?.(position, position);
    }
  }

  function scannerStatusLine() {
    const c = state.config;
    if (!c) return '';
    const ready = Object.entries(c.scanners || {}).filter(([, ok]) => ok).map(([k]) => SCANNER[k] || k);
    return ready.length ? `<small>${esc(ready.join(', '))} đã sẵn sàng</small>` : '<small class="off">Chưa cài scanner nào</small>';
  }

  const fileName = r => r.config?.inputs?.jar?.name || r.config?.inputs?.sbom?.name || r.release_name;
  // What to say when no alert is open. "No alerts" is only good news if there was something to check and it was checked.
  const quiet = s => s.recognized === false ? 'Không nhận ra thư viện nào trong tệp này' : s.checked === false ? 'Chưa kiểm tra được cảnh báo' : 'Không có cảnh báo nào đang mở';
  function summaryLine(s) {
    if (!s) return '';
    const parts = [[s.fix, 'cần sửa', 'red'], [s.review, 'cần xem lại', 'amber'], [s.suggested, 'có thể bỏ qua', 'green']].filter(([n]) => n);
    return parts.length ? parts.map(([n, word, tone]) => `<span class="tally ${tone}">${count(n, word)}</span>`).join('') : `<span class="muted">${quiet(s)}</span>`;
  }

  // ------------------------------------------------------------------ Kiểm tra JAR

  function newView() {
    const {projects, releases, analyses} = state.workspace;
    const releaseName = id => releases.find(r => r.id === id);
    const scanners = state.config?.scanners || {};
    const options = releases.map(r => [r.id, `${projects.find(p => p.id === r.project)?.name || '—'} · ${r.name}`]);
    const recent = analyses.slice(0, 5).map(a => `<button class="recent" type="button" data-action="open" data-value="${esc(a.id)}">
        <span class="recent-name"><strong>${esc(a.jar || a.sbom || releaseName(a.release)?.name || '—')}</strong><small>${formatTime(a.created)}</small></span>
        <span class="recent-result">${a.status === 'complete' ? summaryLine(a.summary) || '<span class="muted">Hoàn tất</span>' : mapped(RUN_STATUS, a.status)}</span></button>`).join('');
    return `<div class="narrow">${pageHead('Kiểm tra một tệp JAR', 'Tìm thư viện ẩn bên trong, rồi cho biết cảnh báo nào là thật và cảnh báo nào có thể bỏ qua.')}
      <form data-form="analysis" class="card card-pad stack">
        <label class="drop" data-drop><input type="file" name="jar" accept=".jar,.war" data-pick>
          <strong data-picked>Kéo tệp JAR hoặc WAR vào đây</strong><small data-size>hoặc bấm để chọn tệp, tối đa 100 MB. Tệp được xử lý trên máy này.</small></label>
        ${details('Thêm SBOM có sẵn', `<label class="field"><span class="field-label">SBOM CycloneDX (JSON)</span><input type="file" name="sbom" accept=".json"></label>
          <p class="hint">Có SBOM thì kết quả sẽ đối chiếu SBOM với mã trong JAR. Nếu chỉ có SBOM, bỏ trống ô JAR.</p>`)}
        ${details('Tùy chọn', `<div class="form-row">
          <label class="check"><input type="checkbox" name="registry" value="true"><span><strong>Tra cứu bản vá trên mạng</strong>
            <small>Kết luận được nhiều cảnh báo hơn nhưng chậm hơn. Chỉ gửi tên thư viện, mã CVE và mã băm của JAR tới Maven Central, OSV, GitHub và NVD.</small></span></label>
          <fieldset><legend>Scanner</legend><div class="check-row">${['osv', 'trivy', 'grype'].map(id =>
            `<label><input type="checkbox" name="scanner_opt" value="${id}"${scanners[id] ? ' checked' : ' disabled'}> ${SCANNER[id]}${scanners[id] ? '' : ' <span class="muted">(chưa cài)</span>'}</label>`).join('')}</div></fieldset>
          <label class="field"><span class="field-label">Lưu vào</span><select name="release"><option value="">Kiểm tra nhanh (tự đặt theo tên tệp)</option>${options.map(([id, name]) =>
            `<option value="${esc(id)}"${id === state.selectedRelease ? ' selected' : ''}>${esc(name)}</option>`).join('')}</select></label></div>`, Boolean(state.selectedRelease))}
        ${errorBox}
        <button class="button primary large">Kiểm tra</button>
      </form>
      ${recent ? `<section class="section-gap"><h2 class="list-title">Gần đây</h2><div class="card">${recent}</div></section>` : ''}</div>`;
  }

  // ------------------------------------------------------------------ Lịch sử

  function runsView() {
    const {projects, releases, analyses} = state.workspace;
    const blocks = projects.map(p => {
      const own = releases.filter(r => r.project === p.id);
      const rows = own.flatMap(r => {
        const runs = analyses.filter(a => a.release === r.id);
        if (!runs.length) return [[`<strong>${esc(r.name)}</strong>`, '<span class="muted">Chưa kiểm tra</span>', '—', btn('Kiểm tra', 'new-for', r.id, 'concise')]];
        return runs.map((a, i) => [
          i ? `<span class="muted">${esc(r.name)}</span>` : `<strong>${esc(r.name)}</strong>`,
          a.status === 'complete' ? summaryLine(a.summary) || '<span class="muted">Chạy bằng phiên bản cũ</span>' : mapped(RUN_STATUS, a.status),
          formatTime(a.created), btn('Mở', 'open', a.id, 'concise')]);
      });
      return card(esc(p.name), '', table(['Tệp hoặc bản phát hành', 'Kết quả', 'Thời điểm', ''], rows, 'Chưa có bản phát hành.'), btn('Thêm bản phát hành', 'add-release', p.id, 'quiet concise'));
    }).join('');
    return pageHead('Lịch sử', 'Mọi lần kiểm tra được lưu trên máy này.', btn('Tạo project', 'add-project')) +
      `<div class="stack">${blocks || card('Chưa có lần kiểm tra nào', '', `<p class="empty">Tải một tệp JAR để bắt đầu.</p>${link('Kiểm tra JAR', '#new', 'button primary')}`)}</div>`;
  }

  function nameDialog(project) {
    showDialog(project ? 'Thêm bản phát hành' : 'Tạo project', `<form data-form="name" data-id="${esc(project)}" class="form-row">
      <label class="field"><span class="field-label">${project ? 'Tên bản phát hành' : 'Tên project'}</span><input name="name" maxlength="100" required autocomplete="off"></label>
      ${errorBox}<div><button class="button primary">Lưu</button></div></form>`);
  }

  // ------------------------------------------------------------------ Kết quả

  function progressCard() {
    const s = state.status || {};
    const p = s.progress;
    const steps = p?.steps || s.steps || ['Đọc JAR và nhận diện thư viện', 'Tra cứu lỗ hổng', 'So sánh mã với bản vá', 'Chạy scanner'];
    const at = p ? p.step : -1;
    const unit = at === 2 ? 'cảnh báo' : 'lượt';
    return `<section id="progress" class="card card-pad progress" aria-live="polite">
      <h2>${p ? `Bước ${at + 1}/${steps.length}: ${esc(steps[at])}` : 'Đang chờ tới lượt'}</h2>
      <progress max="${steps.length}" value="${p ? at + (p.total ? p.done / p.total : 0) : 0}" aria-label="Tiến độ kiểm tra"></progress>
      <ol class="steps">${steps.map((name, i) => `<li class="${i < at ? 'done' : i === at ? 'now' : ''}">${esc(name)}${i === at && p.total ? `<span class="muted"> ${p.done}/${p.total} ${unit}</span>` : ''}</li>`).join('')}</ol>
      <p class="muted">${p ? `Đã chạy ${p.seconds} giây. ` : ''}JAR lớn có thể mất vài phút. Bạn có thể rời trang, kết quả vẫn được lưu.</p></section>`;
  }

  function resultsView() {
    const r = state.row;
    if (!r) return pageHead('Kết quả', '') + card('Chưa mở kết quả nào', '', `<p class="empty">Tải một tệp JAR, hoặc mở lại một lần kiểm tra trong lịch sử.</p><div class="actions">${link('Kiểm tra JAR', '#new', 'button primary')}${link('Lịch sử', '#runs')}</div>`);
    const v = r.view;
    const sbom = r.config?.inputs?.jar && r.config?.inputs?.sbom;
    const head = `<div class="page-head result-head"><div><h1>${esc(fileName(r))}</h1><p>${esc(r.project_name)} · ${formatTime(r.created)}${sbom ? ` · đối chiếu với ${esc(sbom.name)}` : ''}</p></div>
      <div class="actions">${v || r.status === 'failed' ? btn('Chạy lại', 'rerun', '', 'quiet') : ''}${v ? btn('Tải kết quả', 'download', '', 'primary') : ''}</div></div>`;
    const failed = r.status === 'failed' ? `<p class="callout danger">${esc(r.error || 'Không kiểm tra được tệp này.')}</p>` : '';
    if (!v) return `<div class="narrow">${head}${failed ? `${failed}<p class="section-gap">${link('Kiểm tra tệp khác', '#new', 'button primary')}</p>` : progressCard()}</div>`;
    const {tab} = route();
    const s = v.summary;
    const counts = {alerts: s.open, libraries: s.libraries};
    return `<div class="result">${head}${failed}${headline(v)}
      <div class="tabs" role="tablist">${Object.entries(TABS).map(([id, name]) =>
        `<a role="tab" id="tab-${id}" aria-selected="${tab === id}" href="#results/${id}">${name}${id in counts ? ` <span>${counts[id]}</span>` : ''}</a>`).join('')}</div>
      <div role="tabpanel" aria-labelledby="tab-${tab}">${{alerts: alertsTab, libraries: librariesTab, evidence: evidenceTab}[tab](v)}</div></div>`;
  }

  function headline(v) {
    const s = v.summary;
    const parts = [s.fix && count(s.fix, 'cần sửa'), s.review && count(s.review, 'cần xem lại'), s.suggested && count(s.suggested, 'có thể bỏ qua')].filter(Boolean);
    const title = parts.length ? `${s.open} cảnh báo: ${joinWords(parts)}` : quiet(s);
    const fresh = v.alerts.filter(a => a.new && !a.guess && a.group !== 'ignored').length;
    const guessed = v.alerts.filter(a => a.guess).length;
    const lines = [];
    if (!parts.length && s.recognized === false) lines.push('Vì vậy chưa thể kết luận tệp này an toàn.');
    if (s.hidden) lines.push(`Tìm thấy ${s.hidden} thư viện không có trong khai báo Maven của JAR${fresh ? `, làm lộ ra ${fresh} cảnh báo mà scanner bỏ sót` : ''}.`);
    if (guessed || s.other) lines.push(`${s.guessed_libraries} thư viện chỉ đoán được phiên bản, nên công cụ tra mọi lỗ hổng của chúng${guessed ? ` và thêm ${guessed} cảnh báo mà scanner không báo` : ''}.${s.other ? ` Còn ${s.other} lỗ hổng ít khả năng hơn được liệt kê riêng ở cuối mục Cảnh báo.` : ''}`);
    if (s.ignored) lines.push(`Bạn đã bỏ qua ${s.ignored} cảnh báo.`);
    const broken = v.scanners.filter(x => x.error);
    return `<section class="headline"><p class="headline-title">${title}</p>${lines.length ? `<p>${lines.join(' ')}</p>` : ''}
      ${v.updating ? '<p class="updating" role="status">Đang cập nhật số liệu scanner theo lựa chọn của bạn…</p>' : ''}
      ${v.legacy ? `<p class="callout warning">Kết quả này do phiên bản cũ tạo ra. ${btn('Chạy lại', 'rerun', '', 'concise')} để dùng phiên bản thư viện mà JAR tự khai báo.</p>` : ''}
      ${s.guesses_not_looked_up && !v.updating && !v.legacy ? `<p class="callout warning">${s.guesses_not_looked_up} thư viện chỉ đoán được phiên bản và chưa được tra đủ lỗ hổng, nên danh sách dưới đây có thể thiếu.${v.scan_error ? ` ${esc(v.scan_error)}` : ` ${btn('Chạy lại', 'rerun', '', 'concise')} để tra đủ.`}</p>` : ''}
      ${broken.length ? `<p class="callout warning">${broken.map(x => `${esc(SCANNER[x.name] || x.name)}: ${esc(x.error)}`).join('<br>')}</p>` : ''}
      ${v.notes.length ? `<p class="callout warning">${v.notes.map(esc).join('<br>')}</p>` : ''}
      ${s.unconfirmed_libraries && route().tab !== 'libraries' ? `<p class="callout">${s.unconfirmed_libraries} thư viện chưa được bạn xác nhận nên chưa có trong kết quả chính thức. ${link('Xem và xác nhận', '#results/libraries', 'text-link')}</p>` : ''}</section>`;
  }

  // ---- Cảnh báo

  const severityPill = a => mapped(SEVERITY, a.severity);
  function visible(v) {
    const {text, severity, hidden} = state.filter;
    const needle = text.trim().toLowerCase();
    return v.alerts.filter(a => (!severity || a.severity === severity) && (!hidden || a.hidden) &&
      (!needle || `${a.cve} ${a.osv_id} ${a.ga} ${a.title}`.toLowerCase().includes(needle)));
  }

  function alertsTab(v) {
    const f = state.filter;
    const tools = v.alerts.length > 5 ? `<div class="filters"><label class="grow"><span class="sr-only">Tìm</span><input name="filter-text" type="search" placeholder="Tìm theo CVE hoặc thư viện" value="${esc(f.text)}"></label>
      <label><span class="sr-only">Mức độ</span><select name="filter-severity"><option value="">Mọi mức độ</option>${Object.entries(SEVERITY).filter(([id]) => v.alerts.some(a => a.severity === id)).map(([id, [name]]) =>
        `<option value="${id}"${f.severity === id ? ' selected' : ''}>${name}</option>`).join('')}</select></label>
      ${v.alerts.some(a => a.hidden) && v.alerts.some(a => !a.hidden) ? `<label class="check-inline"><input type="checkbox" name="filter-hidden"${f.hidden ? ' checked' : ''}> Chỉ thư viện ẩn</label>` : ''}</div>` : '';
    return `${tools}<div id="alert-list">${alertGroups(v)}</div>${otherCves(v)}${scannerTable(v)}`;
  }

  function alertGroups(v) {
    const shown = visible(v);
    if (!shown.length) return `<p class="empty">${v.alerts.length ? 'Không có cảnh báo nào khớp bộ lọc.' : v.summary.recognized && v.summary.checked ? 'Các scanner không báo lỗ hổng nào cho những thư viện đã nhận ra.' : 'Chưa có gì để hiển thị.'}</p>`;
    const pick = g => shown.filter(a => a.group === g);
    return fixGroup(v, pick('fix')) + reviewGroup(pick('review')) + suggestedGroup(pick('suggested')) + ignoredGroup(pick('ignored'));
  }
  function group(title, tone, n, help, content, trailing = '') {
    return n ? `<section class="group ${tone}"><header><h2><i aria-hidden="true"></i>${title} <span>${n}</span></h2>${trailing}</header>${help ? `<p class="muted">${help}</p>` : ''}${content}</section>` : '';
  }

  function fixGroup(v, alerts) {
    const cards = v.upgrades.map(u => {
      const rows = alerts.filter(a => a.ga === u.ga);
      if (!rows.length) return '';
      const advice = !u.to ? '' : u.is_outer ? `Nâng lên ${esc(u.to)} trở lên` : `Cần bản ${esc(u.to)} trở lên`;
      return `<div class="card library-card"><header><div><strong>${esc(u.name)}</strong> <span class="muted">${esc(u.version)}</span>${u.hidden ? ' ' + pill('Thư viện ẩn', '') : ''}</div>
        ${advice ? `<span class="advice">${advice}</span>` : ''}</header>${rows.map(a => alertRow(a)).join('')}</div>`;
    }).join('');
    return group('Cần sửa', 'red', alerts.length, 'Mã lỗi có thật trong JAR. Phiên bản nên dùng lấy theo dữ liệu OSV.', cards);
  }

  function reviewGroup(alerts) {
    const byReason = Map.groupBy ? Map.groupBy(alerts, a => a.reason_code) : alerts.reduce((m, a) => m.set(a.reason_code, [...(m.get(a.reason_code) || []), a]), new Map());
    const last = codeName => codeName === 'guessed_version';  // no scanner reports these, so they come after the rest
    const blocks = [...byReason.entries()].sort((a, b) => last(a[0]) - last(b[0]) || b[1].length - a[1].length).map(([codeName, rows]) =>
      row(`reason:${codeName}`, `<span class="grow">${esc(rows[0].reason)}</span><span class="muted">${rows.length} cảnh báo</span>`,
        (codeName === 'version_unsettled' ? `<p>${link('Chọn phiên bản đúng ở mục Thư viện', '#results/libraries', 'text-link')}</p>` : codeName === 'guessed_version' ? `<p>Scanner chỉ xét phiên bản đoán được nên không báo các lỗi này. Nếu biết chắc phiên bản, ${link('hãy xác nhận ở mục Thư viện', '#results/libraries', 'text-link')}.</p>` : '') + rows.map(a => alertRow(a, true)).join('')));
    const online = alerts.filter(a => a.can_retry_online).length;
    return group('Cần xem lại', 'amber', alerts.length, 'Chưa đủ bằng chứng để kết luận, nên cảnh báo được giữ nguyên.', `<div class="card">${blocks.join('')}</div>`,
      online ? btn(`Tra cứu bản vá trên mạng (${online})`, 'online', '', 'concise') : '');
  }

  function suggestedGroup(alerts) {
    return group('Có thể bỏ qua', 'green', alerts.length, 'Mã trong JAR cho thấy lỗi đã được vá hoặc không có mặt. Cần bạn xác nhận.',
      `<div class="card">${alerts.map(a => alertRow(a)).join('')}</div>`, alerts.length > 1 ? btn(`Xác nhận cả ${alerts.length}`, 'ignore-all', '', 'concise') : '');
  }
  function ignoredGroup(alerts) {
    return group('Đã bỏ qua', 'neutral', alerts.length, '', `<div class="card">${alerts.map(a => alertRow(a)).join('')}</div>`);
  }

  function alertRow(a, nested = false) {
    const reports = a.scanners.map(s => SCANNER[s] || s);
    const possible = a.possible_versions.length > 4 ? [...a.possible_versions.slice(0, 2), '…', a.possible_versions.at(-1)] : a.possible_versions;
    const facts = [
      a.guess ? `${esc(a.version)} chỉ là bản gần giống nhất${possible.length ? `. Các bản có thể là bản thật và có lỗi này: ${esc(possible.join(', '))}` : ''}.` : '',
      a.why ? `${esc(a.why)}.` : '',
      a.group === 'fix' && a.title ? `${esc(a.reason)}: ${esc(a.proof)}` : a.proof, a.reach_text,
      a.fixed_in ? `Bản đã sửa gần nhất theo OSV: ${esc(a.fixed_in)}.` : '',
      reports.length ? `${esc(joinWords(reports))} báo cảnh báo này${a.new ? ' sau khi thêm thư viện tìm được' : ''}.` : 'Không scanner nào báo cảnh báo này.',
      a.note ? `Lý do bạn ghi: ${esc(a.note)}` : '',
    ].filter(Boolean);
    const target = `${a.cve}|${a.ga}`;
    const evidence = a.has_verdict ? btn('Xem bằng chứng kỹ thuật', 'evidence', target, 'quiet concise') : '';
    const links = a.links.slice(0, 1).map(u => `<a class="text-link" href="${esc(u)}" target="_blank" rel="noopener noreferrer">Đọc thông báo lỗ hổng</a>`).join('');
    let actions = `<div class="actions">${evidence}${links}</div>`;
    if (a.group === 'suggested') {
      actions = `<form data-form="ignore" data-id="${esc(target)}" class="ignore-form"><label class="field"><span class="field-label">Lý do bỏ qua</span>
        <input name="note" maxlength="500" required value="${esc(`${a.reason}. ${a.proof}`.trim())}"></label>${errorBox}
        <div class="actions"><button class="button primary concise">Xác nhận bỏ qua</button>${btn('Giữ cảnh báo', 'keep', target, 'concise')}${evidence}${links}</div></form>`;
    } else if (a.group === 'ignored' || a.reason_code === 'kept' || a.reason_code === 'verdict_changed') {
      actions = `<div class="actions">${btn('Hoàn tác', 'undo-alert', target, 'concise')}${evidence}${links}</div>`;
    }
    const text = nested ? `<span class="muted">${esc(a.name)} ${a.guess ? 'gần giống ' : ''}${esc(a.version)}</span>`
      : `${esc(a.group === 'fix' ? a.title || a.reason : a.reason)}${a.group === 'fix' ? '' : `<span class="subline">${esc(a.name)} ${esc(a.version)}</span>`}`;
    return row(a.id, `${severityPill(a)}<code>${esc(a.cve)}</code><span class="grow">${text}</span>`,
      `${a.title && a.group !== 'fix' ? `<p><strong>${esc(a.title)}</strong></p>` : ''}<ul class="facts">${facts.map(x => `<li>${x}</li>`).join('')}</ul>${actions}`, nested ? 'nested' : '');
  }

  function otherCves(v) {
    if (!v.other.length) return '';
    return `<section class="card section-gap">${row('other-cves', `<span class="grow">Ít khả năng hơn: lỗ hổng khác của thư viện chỉ đoán được phiên bản</span><span class="muted">${v.summary.other}</span>`,
      `<p class="muted">Phiên bản đoán được và các bản lân cận không có những lỗi này, và chưa có bằng chứng nào trong mã. Chúng không được tính là cảnh báo, nhưng cũng chưa được loại trừ.</p>${table(['Thư viện', 'Lỗ hổng'],
        v.other.map(o => [`<strong>${esc(o.name)}</strong><span class="subline">gần giống ${esc(o.versions.join(', '))}</span>`,
          `<div class="cve-list">${o.cves.map(c => `<code title="${esc(c.title)}">${esc(c.cve)}</code>`).join(' ')}</div>`]))}`)}</section>`;
  }

  function scannerTable(v) {
    if (!v.scanners.length) return '';
    const cell = n => n === null ? '<span class="muted">—</span>' : `<strong>${n}</strong>`;
    const waiting = v.summary.unconfirmed_libraries && !v.scanners.some(s => s.confirmed);
    return `<section class="card section-gap">${row('scanners', '<span class="grow">Số cảnh báo từ từng scanner</span>', table(
      ['Scanner', 'Chỉ đọc khai báo', 'Thêm thư viện tìm được', 'Áp dụng mọi gợi ý', 'Đã xác nhận'],
      v.scanners.map(s => [esc(SCANNER[s.name] || s.name), cell(s.input), cell(s.all), cell(s.suggested),
        waiting ? '<span class="muted">Chưa xác nhận thư viện</span>' : v.updating ? '<span class="muted">Đang cập nhật</span>' : cell(s.confirmed)])))}</section>`;
  }

  // ---- Thư viện

  const SOURCE = {'pom.properties': 'JAR khai báo', 'META-INF/DEPENDENCIES': 'JAR khai báo trong META-INF/DEPENDENCIES', bytecode: 'Đoán từ mã lớp', reviewer: 'Bạn đã xác nhận', sbom: 'Có trong SBOM'};
  const matchText = l => l.reference_classes ? `${l.matched}/${l.reference_classes} lớp khớp` : '';

  function librariesTab(v) {
    const by = (...states) => v.libraries.filter(l => states.includes(l.status));
    const open = by('pending', 'unsettled');
    const stated = open.filter(l => l.status === 'pending' && l.version_source !== 'bytecode');
    const rest = open.filter(l => !stated.includes(l));
    const statedCard = stated.length ? `<div class="card">${stated.map(libraryRow).join('')}</div>` : '';
    const restCard = rest.length ? `<h3 class="list-title">Phiên bản chỉ là phỏng đoán</h3><p class="muted">Nhận ra từ mã lớp, JAR không khai báo phiên bản. Nên kiểm tra từng thư viện.</p><div class="card">${rest.map(libraryRow).join('')}</div>` : '';
    const simple = (rows, extra) => table(['Thư viện', 'Phiên bản', ''], rows.map(l => [`<strong>${esc(l.name)}</strong><span class="subline">${esc(l.ga.split(':')[0])}</span>`, esc(l.versions.join(', ')), extra(l)]));
    const fold = (key, title, rows, extra) => rows.length ? row(key, `<span class="grow">${title}</span><span class="muted">${rows.length}</span>`, simple(rows, extra)) : '';
    const folds = fold('libs:confirmed', 'Bạn đã xác nhận', by('confirmed'), l => btn('Hoàn tác', 'undo-library', l.id, 'concise')) +
      fold('libs:declared', 'JAR hoặc SBOM đã khai báo', by('declared'), l => `<span class="muted">${l.version_source === 'sbom' ? SOURCE.sbom : matchText(l)}</span>`) +
      fold('libs:variant', 'Bản đóng gói khác của cùng thư viện, không tính cảnh báo', by('variant'), l => `<span class="muted">Đã tính ở ${esc(l.variant_of.split(':')[1])}</span> ${btn('Dùng bản này', 'use-variant', l.id, 'quiet concise')}`) +
      fold('libs:rejected', 'Bạn đã loại', by('rejected'), l => btn('Hoàn tác', 'undo-library', l.id, 'concise'));
    return group('Cần bạn xác nhận', 'amber', open.length, 'Thư viện được tìm thấy qua mã lớp, không có tệp khai báo Maven riêng trong JAR.', statedCard + restCard,
      stated.length > 1 ? btn(`Xác nhận ${stated.length} thư viện JAR đã khai báo phiên bản`, 'accept-stated', '', 'primary concise') : '') +
      (folds ? `<section class="group"><header><h2>${open.length ? 'Còn lại' : 'Tất cả thư viện'}</h2></header><div class="card">${folds}</div></section>` : '') +
      (v.libraries.length ? '' : '<p class="empty">Không nhận ra thư viện nào trong tệp này.</p>');
  }

  function libraryRow(l) {
    const note = [SOURCE[l.version_source], matchText(l), l.unlisted ? 'không có trong danh sách phụ thuộc của JAR' : ''].filter(Boolean).join(' · ');
    const choose = l.status === 'unsettled' || l.versions.length > 1;
    return `<div class="library-row"><div class="grow"><strong>${esc(l.name)}</strong> ${choose ? pill('Chưa rõ phiên bản', 'amber') : `<span>${esc(l.versions[0])}</span>`}<span class="subline">${esc(l.ga.split(':')[0])} · ${esc(note)}</span></div>
      <div class="actions">${choose ? btn('Chọn phiên bản', 'library', l.id, 'concise') : btn('Đúng', l.guess_alerts ? 'library' : 'accept', l.id, 'concise')}${btn('Không phải', 'reject', l.id, 'concise')}${choose ? '' : btn('Chi tiết', 'library', l.id, 'quiet concise')}</div></div>`;
  }

  function libraryDialog(id) {
    const l = state.row.view.libraries.find(x => x.id === id);
    if (!l) return;
    const picked = l.versions.length > 1 ? -1 : l.candidates.findIndex(c => l.versions.includes(c.version));
    showDialog(l.name, `<p class="muted">${esc(l.ga)} · ${esc(matchText(l))}</p>
      <form data-form="library" data-id="${esc(id)}" class="form-row">
        <fieldset><legend>Phiên bản</legend><div class="options">${l.candidates.map((c, i) => `<label class="check"><input type="radio" name="candidate" value="${i}" required${i === picked ? ' checked' : ''}>
          <span><strong>${esc(c.version)}</strong>${c.check === 'conflict' ? ' ' + pill('Khác khai báo của JAR', 'amber') : c.check === 'confirmed' ? ' ' + pill('Khớp khai báo của JAR', 'green') : ''}
          <small>${esc(c.check === 'confirmed' || c.check === 'conflict' ? c.detail : 'Đoán từ mã lớp, JAR không khai báo phiên bản.')}</small></span></label>`).join('')}
          <label class="check"><input type="radio" name="candidate" value="other"><span><strong>Phiên bản khác</strong><input name="version" maxlength="200" aria-label="Phiên bản khác" autocomplete="off"></span></label></div></fieldset>
        ${l.guess_alerts ? `<p class="callout warning">Công cụ chỉ tìm được bản gần giống nhất, có thể không phải bản thật. Xác nhận phiên bản sẽ bỏ các cảnh báo chỉ đúng với phiên bản khác (hiện có ${l.guess_alerts}).</p>` : ''}
        <label class="field"><span class="field-label">${l.guess_alerts ? 'Vì sao bạn biết đúng phiên bản này?' : 'Ghi chú'}</span><input name="note" maxlength="500" autocomplete="off"${l.guess_alerts ? ' required' : ''}></label>${errorBox}
        <div class="actions"><button class="button primary">Dùng phiên bản này</button>${btn('Không phải thư viện này', 'reject', id)}</div></form>`);
  }

  // ---- Tải kết quả, chạy lại

  function downloadDialog(target = 'approved') {
    const v = state.row.view;
    const files = state.evidence?.evaluation?.files || {};
    if (busy() || !state.evidence?.recorded) return notify(busy() ? 'Đang cập nhật kết quả. Thử lại sau vài giây.' : 'Lần kiểm tra này chưa lưu tệp kết quả. Hãy chạy lại.');
    const s = v.summary;
    const missing = [s.unconfirmed_libraries && `${s.unconfirmed_libraries} thư viện`, s.suggested && `${s.suggested} gợi ý bỏ qua`].filter(Boolean);
    const warning = target === 'approved' && missing.length ? `<p class="callout warning">Chưa gồm ${joinWords(missing)} bạn chưa xác nhận.${v.scanners.some(x => x.all) && v.scanners.every(x => !x.confirmed) ? ' Scanner đọc SBOM này sẽ báo 0 cảnh báo, không có nghĩa là JAR an toàn.' : ''}</p>`
      : target === 'preview' && missing.length ? `<p class="callout warning">Gồm cả ${joinWords(missing)} chưa có người xác nhận. Không nên dùng làm kết quả chính thức.</p>` : '';
    const entry = (f, name, help) => `<li><div class="grow"><strong>${esc(name)}</strong><small>${esc(help)}</small></div><a class="button concise" href="${fileUrl(f.file)}" download>Tải <span class="muted">${esc(formatBytes(f.bytes))}</span></a></li>`;
    const listed = (files[target] || []).map(f => entry(f, ...(FILES[f.file.split('/').pop()] || [f.file, ''])));
    const others = (files['before.cdx.json'] || []).map(f => entry(f, 'SBOM ban đầu', 'Trước khi thêm thư viện tìm được'));
    showDialog('Tải kết quả', `<div class="segmented" role="group" aria-label="Loại kết quả">${[['approved', 'Đã xác nhận'], ['preview', 'Bản nháp']].map(([id, label]) =>
      `<button type="button" class="button concise${id === target ? ' active' : ''}" aria-pressed="${id === target}" data-action="download" data-value="${id}">${label}</button>`).join('')}</div>${warning}
      <ul class="files">${listed.join('')}${others.join('')}<li><div class="grow"><strong>Bằng chứng đầy đủ</strong><small>Mọi bước, mã băm và lệnh scanner</small></div><a class="button concise" href="${fileUrl('proof-trace.json')}" download>Tải</a></li></ul>`);
  }

  function onlineDialog() {
    showDialog('Tra cứu bản vá trên mạng', `<p>Công cụ sẽ chạy lại tệp này và tải thêm bản vá, phiên bản tham chiếu để so sánh mã. Có thể mất vài phút.</p>
      <p class="muted">Chỉ gửi tên thư viện, mã CVE và mã băm của JAR tới Maven Central, OSV, GitHub và NVD. Tệp JAR không được gửi đi. Các lựa chọn của bạn được giữ nguyên.</p>
      <div class="actions">${btn('Chạy lại với tra cứu trên mạng', 'rerun', 'online', 'primary')}${btn('Để sau', 'close')}</div>`);
  }

  function ignoreAllDialog() {
    const rows = state.row.view.alerts.filter(a => a.group === 'suggested');
    showDialog(`Bỏ qua ${rows.length} cảnh báo`, `<div class="cve-list">${rows.map(a => pill(a.cve, 'green')).join('')}</div>
      <form data-form="ignore-all" class="form-row"><label class="field"><span class="field-label">Lý do bỏ qua</span><input name="note" maxlength="500" required value="Mã trong JAR cho thấy lỗi đã được vá hoặc không có mặt."></label>${errorBox}
      <div><button class="button primary">Xác nhận bỏ qua</button></div></form>`);
  }

  // ------------------------------------------------------------------ decisions

  async function decide(items, message, {note = '', undo = ''} = {}) {
    const tracking = ++state.generation;
    clearTimeout(state.timer);
    const id = state.row.id;
    try {
      await post(`/analyses/${id}/decisions`, {revision: state.row.revision, items, note});
    } catch (err) {
      watch(tracking);
      throw err;
    }
    state.row = await request('/analyses/' + id);
    if (tracking !== state.generation) return;
    if (dialog.open) dialog.close();
    render();
    notify(message, undo);
    watch(tracking);
  }
  const alertItem = (target, action) => ({cve: target.split('|')[0], ga: target.split('|')[1], action});
  const libraryOf = id => state.row.view.libraries.find(l => l.id === id);

  // ------------------------------------------------------------------ Bằng chứng kỹ thuật

  function evidenceTab() {
    const ev = state.evidence;
    if (busy() && !ev?.recorded) return '<p class="empty">Bằng chứng sẽ có khi kiểm tra xong.</p>';
    if (!ev?.recorded) return card('Chưa có bằng chứng', '', `<p class="callout warning">${esc(ev?.message || 'Lần kiểm tra này chưa lưu bằng chứng.')} ${btn('Chạy lại', 'rerun', '', 'concise')}</p>`);
    const raw = (ev.evaluation.raw_files || []).map(f => `<a class="text-link" href="${fileUrl(f)}" target="_blank" rel="noopener">${esc(f)}</a>`);
    return `${busy() ? '<p class="callout warning">Bằng chứng dưới đây là của lần tính trước, đang được cập nhật.</p>' : ''}${evidenceSection(ev)}
      ${raw.length ? card('Kết quả thô của scanner', '', `<div class="cve-list">${raw.join(' · ')}</div>`) : ''}`;
  }

  const verdictKey = v => `${v.ga}|${v.cve}|${v.osv_id || ''}`;

  function evidenceSection(ev) {
    const verdicts = ev.evaluation.step3 || [];
    const v = verdicts.find(x => verdictKey(x) === state.verdict) || verdicts[0];
    const comps = ev.components || [];
    const compGa = state.component || v?.ga || comps[0]?.ga;
    const comp = comps.find(c => c.ga === compGa) || comps[0];
    const picker = verdicts.length ? `<label class="field inline"><span class="field-label">Kết luận cần truy vết</span><select data-change="verdict">${
      verdicts.map(x => `<option value="${esc(verdictKey(x))}"${v && verdictKey(x) === verdictKey(v) ? ' selected' : ''}>${esc(x.cve)} · ${esc(x.ga)} · ${esc(x.state)}</option>`).join('')}</select></label>` : '';
    const run = ev.run || {};
    return `<section class="evidence">
      <header class="evidence-head"><div><h2>Bằng chứng từng bước</h2>
        <p class="muted">Đi ngược từ kết luận về dữ liệu gốc. Lượt bằng chứng <code>${esc(ev.evaluation.id)}</code> · ${formatTime(ev.evaluation.created_utc)} · run <code>${esc(short(run.id, 8))}</code> ·
        watchlist <code>${esc(run.references?.watchlist?.file || '—')}</code> (${esc(run.references?.watchlist?.refs ?? '—')} JAR, sha256 <code>${esc(short(run.references?.watchlist?.sha256))}</code>) ·
        hồ sơ bản vá sha256 <code>${esc(short(run.references?.method_forms?.sha256))}</code></p></div>${picker}</header>
      <div class="legend-row">${pill('Pipeline đồ án', 'own')} bước 1–3: đọc JAR, nhận diện thư viện, kết luận CVE · ${pill('Công cụ có sẵn', 'tool')} bước 4: Trivy / Grype / OSV-Scanner đọc SBOM/VEX do bước 1–3 sinh ra</div>
      ${step1(ev.step1, v)}
      ${step2(comp, comps)}
      ${v ? step3(v) : card('3 · Vì sao kết luận CVE này', '', '<p class="empty">Lượt này không có verdict CVE nào (không có hồ sơ bản vá khớp component).</p>')}
      ${step4(ev.evaluation.step4?.[state.target], v)}
    </section>`;
  }

  function targetSwitch() {
    return `<div class="segmented" role="group" aria-label="Loại kết quả">${Object.entries(TARGET_VIEW).map(([id, [label]]) =>
      `<button type="button" class="button concise${state.target === id ? ' active' : ''}" aria-pressed="${state.target === id}" data-action="target" data-value="${id}">${label}</button>`).join('')}</div>`;
  }

  function stepTitle(n, title, own) {
    return `<span class="step-no">${n}</span> ${esc(title)} ${own ? pill('Pipeline đồ án', 'own') : pill('Công cụ có sẵn', 'tool')}`;
  }

  function step1(s1, v) {
    if (!s1) return card(stepTitle(1, 'JAR chứa gì', true), '', '<p class="empty">Không có dữ liệu bước 1 (đầu vào chỉ có SBOM).</p>');
    const m = s1.metadata || {};
    const ob = s1.obfuscation || {};
    const n = s1.normalization || {};
    const a = s1.archive || {};
    const ex = n.example_verdict_method || n.example;
    const copies = new Set((v?.copies || []).map(c => c.copy));
    const classRows = Object.values(s1.classes || {})
      .sort((x, y) => (copies.has(y.internal_name) - copies.has(x.internal_name)))
      .slice(0, 12).map(c => [
        `${code(c.internal_name)}${copies.has(c.internal_name) ? ' ' + pill('lớp dùng cho verdict', '') : ''}`,
        code(c.normalized_name), esc(c.methods_with_code), code(short(c.norm_class_hash, 20)), `<span class="subline">${esc(short(c.origin, 24))}</span>`]);
    const metaPairs = [
      ['Tên tệp', code(s1.jar?.name)],
      ['SHA-256', code(s1.jar?.sha256)],
      ['Kích thước', esc(formatBytes(s1.jar?.bytes))],
      ['Lớp .class', `${esc(a.class_entries)} mục · ${esc(a.parsed_ok)} đọc được · ${esc(a.parse_errors)} lỗi đọc · ${esc(a.nested_jars_scanned)} JAR lồng`],
      ['Tọa độ khai báo', m.gav ? `${code(m.gav)} ${pill(m.tier || '', 'neutral')}` : '<span class="muted">Không có</span>'],
      ['Lý do', esc(m.reason || '—')],
      ['Tín hiệu metadata', list((m.signals || []).map(sg => `<span class="subline">${esc(sg.kind)}: <code>${esc(sg.detail)}</code></span>`))],
      m.dependencies_coords?.length ? ['META-INF/DEPENDENCIES', `${esc(m.dependencies_coords.length)} tọa độ khai báo` +
        details('Xem', `<div class="cve-list">${m.dependencies_coords.slice(0, 60).map(c => `<code>${esc(c)}</code>`).join(' ')}</div>`)] : null,
      m.relocations?.length ? ['Relocation khai báo', list(m.relocations.map(r => `<span class="subline"><code>${esc(r.pattern || r.from || JSON.stringify(r))}</code> → <code>${esc(r.shadedPattern || r.to || '')}</code></span>`))] : null,
      ['Shaded / minimized', `${m.is_shaded_build ? 'shaded' : 'không shaded'} · ${m.is_minimized_build ? 'minimized' : 'không minimized'}`],
      ['Obfuscation', `${ob.obfuscated ? pill('Có dấu hiệu obfuscate', 'amber') : pill('Không phát hiện', 'green')} <span class="subline">${esc(ob.detector || '')} · ${esc(ob.reason || '')}</span>`],
    ];
    const norm = `${dl([
      ['Bộ chuẩn hóa', esc(n.engine)],
      ['Ghi chú', esc(n.note || '')],
    ])}${details(`Quy tắc chuẩn hóa trong mã (${(n.rules_in_code || []).length})`, `<ul class="plain">${(n.rules_in_code || []).map(r => `<li>${esc(r)}</li>`).join('')}</ul>`)}
    ${ex ? details(`Ví dụ: <code>${esc(ex.class.split('/').pop())}.${esc(ex.method)}</code> trước và sau chuẩn hóa`, dl([
      ['Descriptor gốc', code(ex.raw_descriptor)],
      ['Descriptor chuẩn hóa', code(ex.descriptor)],
      ['Hash thô → chuẩn hóa', `${code(ex.raw_hash)} → ${code(ex.norm_hash)}`],
      ['Token chuẩn hóa', `<pre class="code-box small">${esc((ex.tokens || []).join('\n'))}</pre>`],
    ]))
      : ''}`;
    return card(stepTitle(1, 'JAR chứa gì', true), 'Đọc archive, metadata Maven, phát hiện obfuscation và chuẩn hóa bytecode.',
      `<div class="grid two">${dl(metaPairs)}<div>${norm}</div></div>` +
      details(`Lớp đã đọc (${esc(s1.classes_listed ?? classRows.length)} lớp được lưu mẫu)`, table(['Lớp trong JAR', 'Tên chuẩn hóa', 'Method có code', 'Hash lớp chuẩn hóa', 'Nguồn'], classRows)));
  }

  function step2(c, comps) {
    const picker = comps.length > 1 ? `<label class="field inline"><span class="field-label">Component</span><select data-change="component">${comps.map(x =>
      `<option value="${esc(x.ga)}"${c && x.ga === c.ga ? ' selected' : ''}>${esc(x.ga)}</option>`).join('')}</select></label>` : '';
    if (!c) return card(stepTitle(2, 'Vì sao nhận ra thư viện này', true), '', '<p class="empty">Không có component nào được nhận diện từ bytecode.</p>', picker);
    const t = c.thresholds || {};
    const used = state.row.view?.libraries.find(l => l.ga === c.ga);
    const pairs = [
      used ? ['Phiên bản dùng trong kết quả', `<strong>${esc(used.versions.join(', '))}</strong> <span class="subline">${esc(SOURCE[used.version_source])}${used.version_source.startsWith('META') || used.version_source === 'pom.properties' ? '; bytecode chứng minh thư viện có mặt, không phải nguồn của số phiên bản này' : ''}</span>`] : null,
      ['Phiên bản khớp nhất theo bytecode', `${list((c.candidate_versions || []).map(x => code(x) + ' '))}${c.tied_versions > 1 ? ` <span class="muted">(${esc(c.tied_versions)} phiên bản hòa)</span>` : ''}`],
      ['Phiên bản khai báo trong JAR (pom.properties, META-INF/DEPENDENCIES)', list((c.declared_versions_in_jar || []).map(x => code(x) + ' '))],
      ['Lớp khớp / lớp gốc tham chiếu', `<strong>${esc(c.matched_classes)}</strong> / ${esc(c.reference_classes)}`],
      ['Độ phủ', `${esc((Number(c.containment) * 100).toFixed(1))}% <span class="subline">${esc(c.containment_kind)}</span>`],
      ['Affinity', esc(c.affinity)],
      ['Relocation', code(c.relocation_rule)],
      ['pom.properties cho GA này', c.hidden_from_metadata === null || c.hidden_from_metadata === undefined ? '<span class="muted">—</span>' :
        c.hidden_from_metadata ? pill('Không có — chỉ nhận ra nhờ bytecode', 'amber') : pill('Có', 'neutral')],
      ['Ngưỡng', `MIN_MATCH = ${esc(t.MIN_MATCH)}, MIN_CONTAIN = ${esc(t.MIN_CONTAIN)} ${t.matches_documentation ? pill('khớp tài liệu', 'green') : pill('lệch tài liệu', 'red')}<span class="subline">${esc(t.documented)} · ${esc(t.source)}</span>`],
      ['Phiên bản có trong DB tham chiếu', `${esc((c.versions_in_reference_db || []).length)} phiên bản` +
        details('Xem', `<div class="cve-list">${(c.versions_in_reference_db || []).map(x => `<code>${esc(x)}</code>`).join(' ')}</div>`)],
    ];
    const refs = (c.reference_candidates || []).map(r => [code(`${r.grp}:${r.artifact}:${r.version}`), esc(r.release_utc || '—'), `${esc(r.origin_count)} / ${esc(r.total_count)}`, code(short(r.jar_sha256, 16))]);
    const samples = (c.matched_class_samples || []).slice(0, 12).map(s => [code(s.observed), code(s.upstream), code(short(s.norm_class_hash, 20))]);
    return card(stepTitle(2, 'Vì sao nhận ra thư viện này', true), `<code>${esc(c.ga)}</code> · Origin-Aware v5 so lớp chuẩn hóa với watchlist tham chiếu.`,
      `<div class="grid two">${dl(pairs)}<div>
        <h3>Bản tham chiếu ứng viên</h3>${table(['Tọa độ', 'Phát hành', 'Lớp gốc / tổng', 'SHA-256 JAR'], refs, 'Không có.')}
        ${c.not_recorded?.length ? `<p class="callout warning section-gap"><strong>Chưa ghi trong lượt này:</strong> ${c.not_recorded.map(esc).join(' · ')}</p>` : ''}
      </div></div>` +
      details(`Lớp quan sát → lớp upstream (mẫu ${samples.length}/${esc(c.matched_classes)})`, table(['Lớp trong JAR', 'Lớp upstream trong DB', 'Hash lớp chuẩn hóa'], samples)),
      picker);
  }

  function step3(v) {
    const pp = v.patch_profile || {};
    const prov = pp.provenance || {};
    const res = v.resolution;
    const counts = c => c.counts || {};
    const copyRows = (v.copies || []).map(c => [code(c.copy), `<span class="subline">${esc(short(c.origin, 24))}</span>`,
      esc(counts(c).exact_vulnerable), esc(counts(c).exact_fixed), esc(counts(c).triplet_vulnerable), esc(counts(c).triplet_fixed), esc(counts(c).missing_hook), esc(counts(c).signature_methods_present)]);
    const resultTone = {vulnerable: 'red', fixed: 'green'};
    const methodRows = (v.methods || []).map(m => [
      `<code>${esc(m.method)}</code><span class="subline"><code>${esc(m.descriptor)}</code></span>`,
      `${pill(m.result || '—', resultTone[m.result] || 'neutral')}<span class="subline">mức ${esc(m.level || '—')}</span>`,
      hashPair(m.observed?.raw, m.observed?.norm),
      hashPair(m.reference?.raw?.vuln, m.reference?.norm?.vuln),
      hashPair(m.reference?.raw?.fixed, m.reference?.norm?.fixed),
      m.triplet ? `<span class="subline">r_ct ${esc(fmt(m.triplet.r_ct))} · r_nt ${esc(fmt(m.triplet.r_nt))} · r_pt ${esc(fmt(m.triplet.r_pt))}</span>` : '<span class="muted">—</span>',
    ]);
    const absent = (v.absent_added_methods || []).map(a => `<code>${esc(a.method || a.signature_key || JSON.stringify(a))}</code>`);
    const refJars = side => (prov[side] || []).map(r => `<span class="subline"><code>${esc(r.version)}</code> · sha256 <code>${esc(short(r.sha256, 16))}</code></span>`);
    const profilePairs = [
      ['Nguồn hồ sơ', pp.source ? pill(pp.source === 'curated' ? 'Hồ sơ có sẵn (curated)' : 'Dựng tự động (on-demand)', pp.source === 'curated' ? '' : 'neutral') : '<span class="muted">Không có hồ sơ</span>'],
      prov.advisory ? ['Advisory', code(prov.advisory)] : null,
      prov.fix_commit ? ['Commit sửa', `<a class="text-link" href="${esc(prov.fix_commit)}" target="_blank" rel="noopener noreferrer">${esc(prov.fix_commit.replace('https://github.com/', ''))}</a>`] : null,
      prov.commits?.length ? ['Commit sửa', list(prov.commits.map(u => `<span class="subline"><code>${esc(u)}</code></span>`))] : null,
      prov.maintainer_advisory ? ['Advisory của bên đóng gói', `<a class="text-link" href="${esc(prov.maintainer_advisory)}" target="_blank" rel="noopener noreferrer">${esc(prov.maintainer_advisory)}</a>`] : null,
      prov.vulnerable_references ? ['JAR tham chiếu bản lỗi', list(refJars('vulnerable_references'))] : null,
      prov.fixed_references ? ['JAR tham chiếu bản vá', list(refJars('fixed_references'))] : null,
      pp.fix_classes?.length ? ['Lớp bị sửa', list(pp.fix_classes.map(c => code(c) + ' '))] : null,
      pp.signature_methods?.length ? ['Method trong chữ ký', `${esc(pp.signature_methods.length)} method (kèm descriptor)` +
        details('Xem', list(pp.signature_methods.map(s => `<span class="subline"><code>${esc(s.class)}.${esc(s.method)}${esc(s.descriptor)}</code> ${pill(s.kind, 'neutral')}</span>`)))] : null,
      res ? ['Trạng thái dựng hồ sơ', `${code(res.status)}${res.detail ? `<span class="subline">${esc(res.detail)}</span>` : ''}`] : null,
      res?.commit_urls?.length ? ['Commit tìm thấy', list(res.commit_urls.slice(0, 6).map(u => `<span class="subline"><code>${esc(u)}</code></span>`))] : null,
    ];
    return card(stepTitle(3, 'Vì sao kết luận CVE này', true), `<code>${esc(v.cve)}</code> (${esc(v.osv_id || '—')}) trên <code>${esc(v.ga)}</code>`,
      `<div class="verdict-line">${mapped(VEX_STATE, v.state)} <span class="muted">nhóm: ${esc(v.group)}</span>
        ${v.evidence_tier ? pill(v.evidence_tier, 'neutral') : ''} ${v.justification ? pill(v.justification, 'neutral') : ''}</div>
      <p class="rule"><strong>${esc(v.rule || 'Không có luật')}</strong> — ${esc(v.rule_text)}</p>
      ${v.detail ? `<p class="muted">${esc(v.detail)}</p>` : ''}
      <div class="grid two section-gap">${dl(profilePairs)}${dl([
        ['Phiếu', `${esc(v.votes?.vuln_votes ?? 0)} khớp bản lỗi · ${esc(v.votes?.fixed_votes ?? 0)} khớp bản vá · ${esc(v.votes?.weak_vuln_votes ?? 0)} thiếu hook · ${esc(v.votes?.present_methods ?? 0)} method có mặt`],
        ['Reachability', `${code(v.reachability?.status)}<span class="subline">${esc(v.reachability?.scope || '')}</span>`],
        v.reachability?.call_chain?.length ? ['Chuỗi gọi', list(v.reachability.call_chain.map(x => `<span class="subline"><code>${esc(x)}</code></span>`))] : null,
        absent.length ? ['Method bản vá thêm vào nhưng vắng trong JAR', list(absent)] : null,
      ])}</div>
      ${copyRows.length ? `<h3 class="section-gap">Từng bản sao lớp</h3>${table(['Bản sao lớp', 'Nguồn', 'Exact lỗi', 'Exact vá', 'Triplet lỗi', 'Triplet vá', 'Thiếu hook', 'Method có chữ ký'], copyRows)}` : ''}
      ${methodRows.length ? `<h3 class="section-gap">Từng method so với tham chiếu</h3><p class="muted small">Mỗi ô hash: dòng trên = hash thô, dòng dưới = hash sau chuẩn hóa. “Mức” là mức khớp mà bộ so khớp đã dùng (raw → norm → triplet).</p><div class="dense">${table(['Method + descriptor', 'Kết quả', 'Trong JAR', 'Tham chiếu bản lỗi', 'Tham chiếu bản vá', 'Triplet CFG/DFG'], methodRows)}</div>`
        : `<p class="muted section-gap">${v.trace_recorded ? 'Không có method nào trong chữ ký có mặt trong JAR.' : 'Lượt này không ghi chi tiết method.'}</p>`}`);
  }

  function fmt(x) {
    return x === null || x === undefined ? '—' : Number(x).toFixed(2);
  }

  function hashPair(raw, norm) {
    const r = [].concat(raw ?? []).filter(Boolean);
    const n = [].concat(norm ?? []).filter(Boolean);
    if (!r.length && !n.length) return '<span class="muted">—</span>';
    return `<span class="hash">${r.map(esc).join('<br>') || '—'}</span><span class="hash norm">${n.map(esc).join('<br>') || '—'}</span>`;
  }

  function step4(s4, v) {
    const scanners = s4?.scanners || {};
    const names = Object.keys(scanners);
    if (!names.length) return card(stepTitle(4, 'Scanner thay đổi thế nào (A → B → C)', false), '', '<p class="empty">Lượt này không chạy scanner.</p>');
    if (!names.includes(state.scanner)) state.scanner = names[0];
    const s = scanners[state.scanner];
    const tabs = `<div class="sub-tabs">${names.map(n => `<button type="button" class="button concise${n === state.scanner ? ' active' : ''}" data-action="scanner" data-value="${esc(n)}">${esc(n)}</button>`).join('')}</div>`;
    const stageCard = (k, label) => {
      const st = s.stages[k];
      const run = st.run || {};
      const tool = st.tool || {};
      return `<div class="stage"><h3>${k} · ${esc(label)}</h3>${dl([
        ['Trạng thái', st.invoked === false ? pill('Không gọi scanner — SBOM rỗng (0 component)', 'neutral') : mapped(STAGE_STATUS, st.status)],
        st.reason ? ['Lý do', esc(st.reason)] : null,
        st.status === 'ran' ? ['Số cảnh báo', `<strong>${esc(st.finding_count)}</strong>`] : null,
        st.input_is_saved_bom !== undefined ? ['Đầu vào = SBOM đã lưu', st.input_is_saved_bom ? pill('Khớp sha256', 'green') : pill('Không khớp', 'red')] : null,
        tool.version ? ['Công cụ', `${esc(tool.scanner)} ${code(tool.version)}${tool.db ? `<span class="subline">DB ${esc(tool.db.file || tool.db.version || '')} ${tool.db.modified_utc ? '· ' + esc(tool.db.modified_utc) : ''} ${tool.db.built ? '· built ' + esc(tool.db.built) : ''}</span>` : ''}`] : null,
        run.command ? ['Lệnh', `<code class="cmd">${esc(run.command.join(' '))}</code>`] : null,
        run.inputs_sha256 ? ['SHA-256 đầu vào', list(Object.entries(run.inputs_sha256).map(([f, h]) => `<span class="subline">${esc(f)} <code>${esc(short(h, 16))}</code></span>`))] : null,
        run.exit_code !== undefined ? ['Exit code', code(run.exit_code)] : null,
        run.raw_output_file ? ['Kết quả thô', `<a class="text-link" href="${fileUrl(run.raw_output_file)}" target="_blank" rel="noopener">${esc(run.raw_output_file)}</a>`] : null,
        run.skipped ? ['Ghi chú', esc(run.skipped)] : null,
      ])}</div>`;
    };
    const tStatus = t => `${mapped(TARGET_STATUS, t.status)}${t.components?.length ? `<span class="subline">${t.components.map(esc).join(', ')}</span>` : ''}${t.tool_annotation ? `<span class="subline">${esc(t.tool_annotation)}</span>` : ''}${t.reason ? `<span class="subline">${esc(t.reason)}</span>` : ''}`;
    const bcTone = x => x === 'bị lọc bởi VEX/config' ? 'green' : x === 'vẫn còn' ? 'red' : 'neutral';
    const current = v ? s.targets.find(t => t.cve === v.cve && t.ga === v.ga) : null;
    const targetRows = s.targets.map(t => [
      `<code>${esc(t.cve)}</code><span class="subline">${esc(t.ga)}</span>`, tStatus(t.A), tStatus(t.B), tStatus(t.C),
      esc(t.A_to_B), pill(t.B_to_C, bcTone(t.B_to_C))]);
    const linkage = s4.vex_linkage || {};
    const linkRows = [
      ...(linkage.cyclonedx_vex || []).map(x => ['CycloneDX VEX', code(x.id), code(x.state), x.serial_matches && x.bom_ref_exists ? pill('serial + bom-ref khớp', 'green') : pill('không khớp', 'red')]),
      ...(linkage.openvex || []).map(x => ['OpenVEX', code(x.id), code(x.status), x.purl_in_bom ? pill('purl có trong SBOM', 'green') : pill('purl không có trong SBOM', 'red')]),
    ];
    return card(stepTitle(4, 'Scanner thay đổi thế nào (A → B → C)', false),
      `${TARGET_VIEW[state.target][0]}: A = đầu vào gốc · B = SBOM làm giàu, chưa có VEX · ${TARGET_VIEW[state.target][1]}.`,
      tabs + (current ? `<div class="callout section-gap-sm"><strong>${esc(current.cve)}</strong> trên ${esc(state.scanner)}: A ${mapped(TARGET_STATUS, current.A.status)} → B ${mapped(TARGET_STATUS, current.B.status)} → C ${mapped(TARGET_STATUS, current.C.status)} · A→B: ${esc(current.A_to_B)} · B→C: ${pill(current.B_to_C, bcTone(current.B_to_C))}</div>` : '') +
      `<div class="stages">${stageCard('A', 'Đầu vào gốc')}${stageCard('B', 'SBOM làm giàu, chưa VEX')}${stageCard('C', 'B + VEX/config')}</div>` +
      details(`Cả ${targetRows.length} CVE đã so sánh ở bước 3`, table(['CVE · component', 'A', 'B', 'C', 'A → B', 'B → C'], targetRows) +
      `<p class="muted small">Bốn trạng thái tách riêng: <strong>Chưa chạy</strong> (scanner không khả dụng / không chọn), <strong>Lỗi khi chạy</strong>, <strong>Không có cảnh báo</strong> (scanner chạy, không báo CVE này), <strong>Bị lọc</strong> (có ở B, mất ở C nhờ VEX/config). “Không có cảnh báo từ trước” không được ghi là đã gỡ.</p>`) +
      (linkRows.length ? details(`Liên kết VEX ↔ SBOM (${linkRows.length})`, table(['Định dạng', 'Advisory', 'Trạng thái', 'Liên kết'], linkRows)) : ''), targetSwitch());
  }

  // ------------------------------------------------------------------ offline

  function offline() {
    $('#navigation').innerHTML = '';
    main.innerHTML = pageHead('SBOM Studio', '') + card('Chưa kết nối dịch vụ phân tích', '',
      `<p>Giao diện này cần dịch vụ cục bộ. Từ thư mục dự án, chạy:</p><pre class="code-box">python -m studio</pre>
       <p class="muted section-gap">Rồi mở <code>http://127.0.0.1:8765</code>. Không có chế độ dữ liệu mẫu.</p>`);
  }

  const VIEWS = {runs: runsView, new: newView, results: resultsView};

  // ------------------------------------------------------------------ events

  const ACTIONS = {
    close: () => dialog.close(),
    open: id => openAnalysis(id),
    'new-for': id => { state.selectedRelease = id; go('new'); },
    'add-project': () => nameDialog(''),
    'add-release': id => nameDialog(id),
    target: id => { state.target = id; render(); },
    scanner: id => { state.scanner = id; render(); },
    download: id => downloadDialog(id || undefined),
    online: () => onlineDialog(),
    'ignore-all': () => ignoreAllDialog(),
    library: id => libraryDialog(id),
    rerun: async mode => {
      const result = await post(`/analyses/${state.row.id}/rerun`, mode === 'online' ? {online: true} : {});
      if (dialog.open) dialog.close();
      await refreshWorkspace();
      await openAnalysis(result.id);
    },
    evidence: target => {
      const [cve, ga] = target.split('|');
      const v = (state.evidence?.evaluation?.step3 || []).find(x => x.ga === ga && (x.cve === cve || x.osv_id === cve));
      if (!v) return notify('Bằng chứng đang được cập nhật. Thử lại sau vài giây.');
      state.verdict = verdictKey(v);
      state.component = ga;
      go('results/evidence');
    },
    keep: target => decide([alertItem(target, 'keep')], 'Đã giữ cảnh báo.', {undo: btn('Hoàn tác', 'undo-alert', target, 'concise')}),
    'undo-alert': target => decide([alertItem(target, 'undo')], 'Đã hoàn tác.'),
    accept: id => decide([{proposal: id, action: 'accept'}], `Đã xác nhận ${libraryOf(id).name}.`, {undo: btn('Hoàn tác', 'undo-library', id, 'concise')}),
    reject: id => decide([{proposal: id, action: 'reject'}], `Đã loại ${libraryOf(id).name}.`, {undo: btn('Hoàn tác', 'undo-library', id, 'concise')}),
    'undo-library': id => decide([{proposal: id, action: 'undo'}], 'Đã hoàn tác.'),
    'use-variant': id => {
      const variant = libraryOf(id);
      const primary = state.row.view.libraries.find(l => l.ga === variant.variant_of);
      if (variant.candidates.length > 1) return libraryDialog(id);
      return decide([{proposal: id, action: 'accept', candidate: 0}, {proposal: primary.id, action: 'reject'}], `Đã dùng ${variant.name} thay cho ${primary.name}.`);
    },
    'accept-stated': () => {
      const rows = state.row.view.libraries.filter(l => l.status === 'pending' && l.version_source !== 'bytecode');
      return decide(rows.map(l => ({proposal: l.id, action: 'accept'})), `Đã xác nhận ${rows.length} thư viện.`);
    },
  };

  document.addEventListener('click', async event => {
    if (event.target.closest('#menu-toggle')) document.body.classList.toggle('menu-open');
    const button = event.target.closest('[data-action]');
    if (!button || !Object.hasOwn(ACTIONS, button.dataset.action)) return;
    button.disabled = true;
    try {
      await ACTIONS[button.dataset.action](button.dataset.value);
    } catch (err) {
      notify(err.message);
    } finally {
      button.disabled = false;
    }
  });

  document.addEventListener('toggle', event => {
    const key = event.target.dataset?.key;
    if (key) state.open[event.target.open ? 'add' : 'delete'](key);
  }, true);

  function showPicked(input) {
    const file = input.files[0];
    const box = input.closest('[data-drop]');
    box.classList.toggle('picked', Boolean(file));
    box.querySelector('[data-picked]').textContent = file ? file.name : 'Kéo tệp JAR hoặc WAR vào đây';
    box.querySelector('[data-size]').textContent = file ? `${formatBytes(file.size)}. Bấm để chọn tệp khác.` : 'hoặc bấm để chọn tệp, tối đa 100 MB. Tệp được xử lý trên máy này.';
  }
  for (const type of ['dragover', 'dragleave', 'drop']) {
    document.addEventListener(type, event => {
      const box = event.target.closest?.('[data-drop]');
      if (type !== 'dragleave') event.preventDefault(); // a file dropped beside the box must not replace the page
      if (!box) return;
      box.classList.toggle('dragging', type === 'dragover');
      if (type === 'drop' && event.dataTransfer.files.length) {
        const input = box.querySelector('input');
        input.files = event.dataTransfer.files;
        showPicked(input);
      }
    });
  }

  document.addEventListener('input', event => {
    const el = event.target;
    if (el.name === 'version' && el.closest('[data-form=library]')) {
      el.form.querySelector('[name=candidate][value=other]').checked = true;
      return;
    }
    if (el.name === 'filter-text') state.filter.text = el.value;
    else if (el.name === 'filter-severity') state.filter.severity = el.value;
    else if (el.name === 'filter-hidden') state.filter.hidden = el.checked;
    else return;
    $('#alert-list').innerHTML = alertGroups(state.row.view);
  });

  document.addEventListener('change', event => {
    const el = event.target;
    if (el.dataset.change === 'verdict') {
      state.verdict = el.value;
      const v = (state.evidence?.evaluation?.step3 || []).find(x => verdictKey(x) === el.value);
      if (v && (state.evidence.components || []).some(c => c.ga === v.ga)) state.component = v.ga;
      render();
    } else if (el.dataset.change === 'component') {
      state.component = el.value;
      render();
    } else if (el.matches('[data-pick]')) {
      showPicked(el);
    }
  });

  const FORMS = {
    name: async (form, fields) => {
      const project = form.dataset.id;
      const item = await post(project ? `/projects/${project}/releases` : '/projects', {name: fields.get('name')});
      await refreshWorkspace();
      dialog.close();
      if (project) {
        state.selectedRelease = item.id;
        go('new');
      } else {
        nameDialog(item.id);
      }
    },
    analysis: async (form, fields) => {
      for (const name of ['jar', 'sbom']) if (!fields.get(name)?.size) fields.delete(name);
      if (!fields.has('jar') && !fields.has('sbom')) throw new Error('Chọn một tệp JAR để kiểm tra.');
      const scanners = fields.getAll('scanner_opt');
      fields.delete('scanner_opt');
      fields.set('scanners', scanners.join(',') || 'osv');
      const result = await post('/analyses', fields);
      state.selectedRelease = '';
      await refreshWorkspace();
      await openAnalysis(result.id);
    },
    ignore: (form, fields) => decide([alertItem(form.dataset.id, 'ignore')], `Đã bỏ qua ${form.dataset.id.split('|')[0]}.`,
      {note: fields.get('note'), undo: btn('Hoàn tác', 'undo-alert', form.dataset.id, 'concise')}),
    'ignore-all': (form, fields) => {
      const rows = state.row.view.alerts.filter(a => a.group === 'suggested');
      return decide(rows.map(a => ({cve: a.cve, ga: a.ga, action: 'ignore'})), `Đã bỏ qua ${rows.length} cảnh báo.`, {note: fields.get('note')});
    },
    library: (form, fields) => {
      const l = libraryOf(form.dataset.id);
      const other = fields.get('candidate') === 'other';
      const item = other ? {proposal: l.id, action: 'edit', candidate: 0, version: fields.get('version').trim()} : {proposal: l.id, action: 'accept', candidate: Number(fields.get('candidate'))};
      const items = [item];
      if (l.variant_of) items.push({proposal: state.row.view.libraries.find(x => x.ga === l.variant_of).id, action: 'reject'});
      return decide(items, `Đã xác nhận ${l.name}.`, {note: fields.get('note')});
    },
  };

  document.addEventListener('submit', async event => {
    const form = event.target;
    if (!Object.hasOwn(FORMS, form.dataset.form || '')) return;
    event.preventDefault();
    const submit = event.submitter;
    if (submit) submit.disabled = true;
    try {
      await FORMS[form.dataset.form](form, new FormData(form));
    } catch (err) {
      const box = form.querySelector('[data-error]');
      if (box) {
        box.textContent = err.message;
        box.hidden = false;
      } else {
        notify(err.message);
      }
    } finally {
      if (submit) submit.disabled = false;
    }
  });

  window.addEventListener('hashchange', event => {
    const page = url => new URL(url).hash.slice(1).split('/')[0];
    const sameResult = page(event.oldURL) === 'results' && page(event.newURL) === 'results';
    render(!sameResult || route().tab === 'evidence');
  });

  (async () => {
    try {
      state.config = await request('/config');
      if (state.config.application !== 'SBOM Studio') throw new Error('not studio');
    } catch {
      offline();
      return;
    }
    try {
      await refreshWorkspace();
      const saved = localStorage.getItem('sbom-studio-selection');
      const pick = state.workspace.analyses.find(a => a.id === saved) || state.workspace.analyses[0];
      if (pick) await openAnalysis(pick.id, '');
      render();
    } catch (err) {
      render();
      notify(err.message);
    }
  })();
})();
