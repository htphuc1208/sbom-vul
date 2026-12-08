'use strict';

(() => {
  const {components, previous, proposals, advisories, hidden} = window.StudioFixtures;
  const routes = [
    ['Không gian làm việc', [['overview', 'Overview', '◫'], ['projects', 'Projects', '▤'], ['new', 'New Analysis', '+']]],
    ['Phân tích', [['before-after', 'Trước / Sau', '⇄'], ['jar-explorer', 'Cấu trúc JAR', '◰'], ['audit', 'SBOM Audit', '☷'], ['recovery', 'Recovery', '↻'], ['dependencies', 'Dependencies', '⌘'], ['vulnerabilities', 'Vulnerabilities', '◇'], ['remediation', 'Remediation', '↗']]],
    ['Quản lý', [['history', 'History', '◷'], ['lab', 'Research Lab', '⊹'], ['settings', 'Settings', '⚙']]],
  ];
  const routeNames = Object.fromEntries(routes.flatMap(([, items]) => items.map(([page, label]) => [page, label])));
  const modes = {
    'sbom-only': ['SBOM-only', 'CycloneDX JSON'],
    'artifact-assisted': ['Artifact-assisted', 'CycloneDX JSON + JAR'],
    'artifact-only': ['Artifact-only', 'JAR'],
  };
  const engineNames = {raw: 'Hash byte từng phần', jnorm: 'jNorm từng phần'};
  const severityColors = {Critical: 'red', High: 'amber', Medium: 'neutral'};
  const confidence = {high: ['Cao', 'green'], medium: ['Trung bình', 'amber'], weak: ['Yếu', 'neutral']};
  const impact = {
    new: ['Newly detected', 'green'], unchanged: ['Unchanged', 'neutral'],
    reconsider: ['Potential false alert', 'amber'], uncertain: ['Uncertain', 'amber'],
    unassessed: ['Unassessed', 'neutral'], 'all-candidates': ['Mọi ứng viên', ''], 'no-candidates': ['Không khớp ứng viên nào', 'neutral'],
    'no-baseline': ['Chưa có SBOM gốc', 'neutral'],
  };
  const actionNames = {accept: 'Accept', reject: 'Reject', edit: 'Edit', defer: 'Defer', undo: 'Hoàn tác'};
  const initial = {
    projectId: 'atlas', analysisId: 'demo', settings: {engine: 'raw', policy: 'review'},
    projects: [{id: 'atlas', name: 'Atlas Gateway', releases: ['v2.4.0', 'v2.3.1']}],
    analyses: [{id: 'demo', projectId: 'atlas', release: 'v2.4.0', mode: 'artifact-assisted', engine: 'raw',
      policy: 'review', example: true, files: ['atlas-gateway.cdx.json', 'atlas-gateway.jar'], review: {}, events: []}],
  };
  const storageKey = 'recovery-sbom2-studio-v1';
  const state = loadState();
  const view = {target: 'preview', selectedDependency: 'text', lab: null};
  const main = document.querySelector('#main');
  const dialog = document.querySelector('#dialog');
  let dialogTrigger;
  let toastTimer;

  function loadState() {
    try {
      const saved = JSON.parse(localStorage.getItem(storageKey));
      if (saved?.projects?.length && saved?.analyses?.length && saved.settings) return saved;
    } catch {
      // A fresh workspace also works in browsers with storage disabled.
    }
    return structuredClone(initial);
  }

  function persist() {
    try {
      localStorage.setItem(storageKey, JSON.stringify(state));
    } catch {
      notify('Trình duyệt chỉ lưu thay đổi trong phiên hiện tại.');
    }
  }

  function escape(value) {
    return String(value ?? '').replace(/[&<>"']/g, char => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    })[char]);
  }

  function pill(text, tone = '') {
    return `<span class="pill ${tone}">${escape(text)}</span>`;
  }

  function badge(map, key) {
    return pill(...map[key]);
  }

  function btn(label, action, value = '', style = '') {
    return `<button class="button ${style}" type="button" data-action="${action}" data-value="${escape(value)}">${escape(label)}</button>`;
  }

  function link(label, route, style = 'button') {
    return `<a class="${style}" href="#${route}">${escape(label)}</a>`;
  }

  function pageHead(title, summary, actions = '') {
    return `<div class="page-head"><div><h1>${title}</h1><p>${summary}</p></div>${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;
  }

  function card(title, subtitle, content, trailing = '') {
    return `<section class="card card-pad"><header class="card-head"><div><h2>${title}</h2>${subtitle ? `<p>${subtitle}</p>` : ''}</div>${trailing}</header>${content}</section>`;
  }

  function table(headers, rows, label = '') {
    return `<div class="table-wrap"><table${label ? ` aria-label="${escape(label)}"` : ''}><thead><tr>${headers.map(header => `<th scope="col">${escape(header)}</th>`).join('')}</tr></thead><tbody>${rows.map(row => `<tr>${row.map(cell => `<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  }

  function metric(icon, title, number, detail, color = '') {
    return `<section class="card metric"><div class="metric-label"><span aria-hidden="true" class="metric-icon ${color}">${icon}</span>${title}</div><div class="metric-value">${number}</div><div class="metric-help">${detail}</div></section>`;
  }

  function select(name, options, value, label) {
    return `<select name="${name}"${label ? ` aria-label="${escape(label)}"` : ''}>${options.map(([id, title]) =>
      `<option value="${escape(id)}"${id === value ? ' selected' : ''}>${escape(title)}</option>`).join('')}</select>`;
  }

  function search(name, label) {
    return `<input type="search" name="${name}" aria-label="${escape(label)}" placeholder="${escape(label)}">`;
  }

  function project() {
    return state.projects.find(p => p.id === state.projectId) ?? state.projects[0];
  }

  function analysis() {
    return state.analyses.find(a => a.id === state.analysisId && a.projectId === project().id);
  }

  function getComponent(id) {
    return components.find(c => c.id === id) || (id === hidden.id ? hidden : null);
  }

  function activeProposals(a = analysis()) {
    return a?.example && a.workflow !== 'audit' ? proposals.filter(p => a.mode !== 'sbom-only' || p.source === 'sbom') : [];
  }

  function componentWithVersion(c, version, confirmed = true) {
    return {...c, confirmed, version, purl: c.group ? `pkg:maven/${c.group}/${c.name}${version ? '@' + version : ''}` : null};
  }

  function inventory(a, target) {
    if (!a?.example) return [];
    if (target === 'before') return a.mode === 'artifact-only' ? null : components;
    const items = new Map((a.mode === 'artifact-only' ? components.filter(c => c.id !== 'vendor') : components)
      .map(c => [c.id, {...c}]));
    for (const p of activeProposals(a)) {
      const decision = a.review[p.id];
      const applied = decision?.action === 'accept' || decision?.action === 'edit';
      const preview = target === 'preview' && !decision?.action;
      const version = applied ? decision.version : p.version;
      if ((applied || preview) && version) {
        items.set(p.component, componentWithVersion(getComponent(p.component), version, applied));
      }
    }
    return [...items.values()];
  }

  function isReady(c) {
    return Boolean(c?.purl && c.version);
  }

  function exactMatches(items) {
    if (!items) return [];
    const indexed = new Map(items.map(c => [c.id, c]));
    return advisories.filter(a => indexed.get(a.component) && a.versions.includes(indexed.get(a.component).version));
  }

  function uncertainty(a, target) {
    const items = inventory(a, target);
    return activeProposals(a).filter(p => !p.version &&
      !['reject', 'edit', 'accept'].includes(a.review[p.id]?.action) &&
      !items?.find(c => c.id === p.component)?.version);
  }

  function candidateResults(p) {
    const plausible = p.candidates.filter(candidate => !candidate.excluded);
    return advisories.filter(a => a.component === p.component).map(a => {
      const outcomes = plausible.map(candidate => a.versions.includes(candidate.version));
      const status = outcomes.every(Boolean) ? 'all-candidates' : outcomes.some(Boolean) ? 'uncertain' : 'no-candidates';
      return {advisory: a, plausible, outcomes, status};
    });
  }

  function compare(a, target) {
    const before = inventory(a, 'before');
    const after = inventory(a, target);
    const oldMatches = new Set(exactMatches(before).map(a => a.id));
    const newMatches = new Set(exactMatches(after).map(a => a.id));
    const findings = [];
    for (const advisory of advisories) {
      const was = oldMatches.has(advisory.id);
      const is = newMatches.has(advisory.id);
      if (!was && !is) continue;
      const old = before?.find(c => c.id === advisory.component);
      const current = after.find(c => c.id === advisory.component);
      let status = 'unchanged';
      let reason = 'Cùng cặp component–advisory ở hai phiên bản SBOM.';
      if (!before) {
        status = 'no-baseline';
        reason = 'Inventory được tạo từ JAR mẫu.';
      } else if (is && !was) {
        status = 'new';
        reason = !old ? 'Component được bổ sung.' : isReady(old) ? 'Tọa độ được cập nhật.' : 'Version được bổ sung.';
      } else if (was && !is) {
        status = isReady(current) && old.version !== current.version ? 'reconsider' : 'unassessed';
        reason = status === 'reconsider' ? 'Version thay đổi và advisory mẫu không còn khớp.' : 'Thiếu tọa độ có thể đánh giá.';
      }
      findings.push({advisory, status, reason, before: old?.version, after: current?.version});
    }
    return {before, after, oldMatches, newMatches, findings, candidateGroups: uncertainty(a, target)};
  }

  function contextName() {
    const a = analysis();
    return `${escape(project().name)}${a ? ' · ' + escape(a.release) : ''}`;
  }

  function currentPage() {
    const route = location.hash.slice(1);
    return Object.hasOwn(routeNames, route) ? route : 'overview';
  }

  function notify(message) {
    const toast = document.querySelector('#toast');
    toast.textContent = message;
    toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.hidden = true; }, 3400);
  }

  function updateNavigation(route) {
    const name = project().name;
    document.querySelector('#workspace-context').innerHTML =
      `<a class="project-switch" href="#projects"><span class="project-mark" aria-hidden="true">${escape(name.split(/\s+/).slice(0, 2).map(word => word[0]).join('').toUpperCase())}</span><span class="project-name"><strong>${escape(name)}</strong><small>${escape(analysis()?.release || 'Chọn release')}</small></span><span aria-hidden="true">⌄</span></a>`;
    document.querySelector('#navigation').innerHTML = routes.map(([title, items]) =>
      `<div class="nav-title">${title}</div>` + items.map(([id, label, icon]) =>
        `<a class="nav-link" href="#${id}"${route === id ? ' aria-current="page"' : ''}><span class="nav-icon" aria-hidden="true">${icon}</span>${label}</a>`).join('')).join('');
    document.querySelector('#breadcrumbs').innerHTML =
      `<a href="#projects">Projects</a><span aria-hidden="true">/</span><strong>${escape(name)}</strong><span aria-hidden="true">/</span><span>${routeNames[route]}</span>`;
  }

  function demoRequired(title) {
    const a = analysis();
    const detail = a ? 'Bản nháp mới có tên tệp và cấu hình. Kết quả sẽ xuất hiện khi kết nối dịch vụ phân tích.' : 'Chọn một phân tích của project để xem các kết quả.';
    return pageHead(title, contextName()) +
      card(a ? 'Bản nháp đang chờ phân tích' : 'Chưa có phân tích', '', `<p class="empty">${detail}</p><div class="actions">${link('New Analysis', 'new', 'button primary')}${btn('Mở dữ liệu mẫu', 'example')}</div>`);
  }

  function revisionSwitch() {
    return select('revision', [['preview', 'Bản xem trước'], ['approved', 'Bản đã duyệt']], view.target, 'Phiên bản so sánh');
  }

  function rowDetail(title, description, extra = '') {
    return `<div class="row-detail"><div><h3>${title}</h3><p>${description}</p></div>${extra}</div>`;
  }

  function bars(model) {
    const rows = ['Critical', 'High', 'Medium'].map(severity => [
      severity,
      advisories.filter(a => a.severity === severity && model.oldMatches.has(a.id)).length,
      advisories.filter(a => a.severity === severity && model.newMatches.has(a.id)).length,
    ]);
    const max = Math.max(1, ...rows.flatMap(([, left, right]) => [left, right]));
    return `<div class="bars">${rows.map(([name, ...counts]) => `<div class="bar-group"><strong>${name}</strong><div class="bar-set">${counts.map((n, index) =>
      `<div class="bar-row" aria-label="${index ? 'Sau' : 'Gốc'}: ${model.before || index ? n : 'chưa có'}"><span class="bar-track" aria-hidden="true"><span class="bar-fill ${index ? 'after' : ''}" style="width:${n / max * 100}%"></span></span><span class="bar-value">${model.before || index ? n : '—'}</span></div>`).join('')}</div></div>`).join('')}</div>`;
  }

  function overview() {
    const a = analysis();
    if (!a?.example) return demoRequired('Tổng quan SBOM');
    const model = compare(a, view.target);
    const ready = model.after.filter(isReady).length;
    const beforeReady = model.before?.filter(isReady).length;
    const pending = activeProposals(a).filter(p => !a.review[p.id] || a.review[p.id].action === 'defer');
    return pageHead('Tổng quan SBOM', contextName() + ' · Java / Maven',
      btn('↓  Xuất báo cáo', 'exports') + link('+  Phân tích mới', 'new', 'button primary')) +
      `<section class="hero"><div><div class="hero-kicker">Phân tích hiện tại</div><h2>${escape(a.files[0])}</h2><p>${modes[a.mode][0]} · ${a.workflow === 'audit' ? 'Chỉ kiểm định' : a.mode === 'sbom-only' ? 'Metadata SBOM' : engineNames[a.engine]} · Snapshot OSV Maven mẫu</p></div>${link('Mở SBOM Audit  →', 'audit')}</section>` +
      `<div class="grid metrics">${metric('▤', 'Component', model.after.length, model.before ? `${model.before.length} trong SBOM gốc` : 'Inventory từ JAR mẫu')}
        ${metric('✓', 'Đủ dữ liệu để quét', `${Math.round(100 * ready / model.after.length)}%`, `${ready}/${model.after.length} component${beforeReady === undefined ? '' : ` · Gốc có ${beforeReady}`}`, 'green')}
        ${metric('◇', 'Chưa đánh giá đủ', model.after.length - ready, 'Thiếu định danh hoặc version chính xác', 'amber')}
        ${metric('↑', 'Phát hiện sau khôi phục', model.newMatches.size, 'Cặp component–advisory theo version', 'red')}</div>` +
      `<div class="grid two">${card('Tác động của khôi phục', 'Số cặp component–advisory theo mức độ', `<div class="legend card-head"><span><i class="swatch"></i>SBOM gốc</span><span><i class="swatch after"></i>${view.target === 'preview' ? 'Xem trước' : 'Đã duyệt'}</span></div>${bars(model)}<div class="chart-foot">Hai lượt dùng chung snapshot Maven mẫu. ${link('Xem chi tiết  →', 'vulnerabilities', 'text-link')}</div>`, revisionSwitch())}
        ${card('Hàng đợi kiểm duyệt', `${pending.length} đề xuất cần xem xét`, (pending.length ? pending.slice(0, 3).map(p =>
          rowDetail(escape(getComponent(p.component).name), escape(p.title), btn('Bằng chứng', 'evidence', p.id, 'quiet concise'))).join('') :
          '<p class="empty">Hàng đợi đã được xử lý.</p>') + link('Mở Recovery  →', 'recovery', 'text-link'))}</div>` +
      `<div class="section-gap">${card('Đánh giá phiên bản nhập nhằng', 'Advisory được kiểm tra trên từng ứng viên còn khả dĩ',
        model.candidateGroups.length ? model.candidateGroups.map(p => rowDetail(escape(getComponent(p.component).name),
          p.candidates.filter(c => !c.excluded).map(c => escape(c.version)).join(' · '), btn('Xem ma trận', 'evidence', p.id, 'concise'))).join('') :
          '<p class="empty">Chưa có nhóm ứng viên cần phân giải ở phiên bản này.</p>')}</div>`;
  }

  function projects() {
    return pageHead('Projects', 'Quản lý project và release trong workspace này.', btn('+ Project', 'project-form', '', 'primary')) +
      `<div class="stack">${state.projects.map(p => card(escape(p.name), `${p.releases.length} release`, p.releases.length ? table(
        ['Release', 'Phân tích', ''], p.releases.map(release => {
          const analyses = state.analyses.filter(a => a.projectId === p.id && a.release === release);
          return [`<strong>${escape(release)}</strong>`, analyses.length, analyses.length ?
            btn('Mở phân tích gần nhất', 'open-analysis', analyses.at(-1).id, 'quiet concise') :
            btn('Phân tích mới', 'new-for', JSON.stringify([p.id, release]), 'quiet concise')];
        }), `Release của ${p.name}`) : '<p class="empty">Chưa có release.</p>', btn('+ Release', 'release-form', p.id))).join('')}</div>`;
  }

  function newAnalysis() {
    const a = analysis();
    const selected = project();
    const release = view.newRelease || a?.release || selected.releases[0];
    return pageHead('Phân tích mới', 'Chọn nguồn dữ liệu và cấu hình cho phân tích Java/Maven.') +
      `<form id="analysis-form" class="stack">${card('Project và release', '', `<div class="form-grid"><div class="field"><label for="project-choice">Project</label>${select('project', state.projects.map(p => [p.id, p.name]), selected.id, 'Project').replace('<select', '<select id="project-choice"')}</div><div class="field"><label for="release-choice">Release</label>${select('release', selected.releases.map(r => [r, r]), release, 'Release').replace('<select', '<select id="release-choice"')}</div></div>`, link('Quản lý release', 'projects', 'text-link'))}
      ${card('Đầu vào', 'Giao diện lưu bản nháp với tên tệp và cấu hình.', `<fieldset><legend>Chế độ phân tích</legend><div class="choice-grid">${Object.entries(modes).map(([id, [title, detail]]) =>
        `<label class="choice"><input type="radio" name="mode" value="${id}" ${id === 'artifact-assisted' ? 'checked' : ''}><span><strong>${title}</strong><small>${detail}</small></span></label>`).join('')}</div></fieldset>
        <div class="form-grid section-gap">${uploadField('sbom', 'SBOM CycloneDX', '.json', 'Tệp .cdx.json hoặc .json')}${uploadField('jar', 'Java artifact', '.jar', 'Tệp .jar')}</div>`)}
      ${card('Cấu hình', '', `<div class="form-grid"><div class="field"><span class="field-label">Phạm vi</span>${select('workflow', [['recover', 'Kiểm định và khôi phục'], ['audit', 'Chỉ kiểm định']], 'recover', 'Phạm vi phân tích')}</div><div class="field" id="engine-field"><span class="field-label">Core phân tích JAR</span>${select('engine', Object.entries(engineNames), state.settings.engine, 'Core phân tích JAR')}</div>
        <div class="field" id="policy-field"><span class="field-label">Áp dụng đề xuất</span>${select('policy', [['review','Review thủ công'], ['auto','Tự động với bằng chứng mạnh']], state.settings.policy, 'Áp dụng đề xuất')}</div></div><div class="callout section-gap">Bộ mẫu dùng advisory minh họa và cho phép thử cả ba chế độ.</div>`)}
      <p id="analysis-error" class="callout warning" role="alert" hidden></p><div class="actions"><button class="button primary" type="submit">Lưu bản nháp</button>${btn('Chạy bộ mẫu', 'run-sample')}</div></form>`;
  }

  function uploadField(name, label, accepts, detail) {
    return `<label class="drop" data-input="${name}"><input type="file" name="${name}" accept="${accepts}"><strong>${label}</strong><small>${detail}</small><span data-filename></span></label>`;
  }

  function changeNewMode(form) {
    const mode = form.elements.mode.value;
    form.querySelector('[data-input=sbom]').hidden = mode === 'artifact-only';
    form.querySelector('[data-input=jar]').hidden = mode === 'sbom-only';
    const auditOnly = form.elements.workflow.value === 'audit';
    form.querySelector('#engine-field').hidden = mode === 'sbom-only' || auditOnly;
    form.querySelector('#policy-field').hidden = auditOnly;
  }

  function saveAnalysis(form, example) {
    const fields = new FormData(form);
    let p = state.projects.find(p => p.id === fields.get('project'));
    let release = fields.get('release');
    const mode = fields.get('mode');
    const required = {'sbom-only': ['sbom'], 'artifact-assisted': ['sbom', 'jar'], 'artifact-only': ['jar']}[mode];
    const errorBox = form.querySelector('#analysis-error');
    const fail = message => {
      errorBox.textContent = message;
      errorBox.hidden = false;
    };
    const files = [];
    if (example) {
      p = state.projects.find(p => p.id === 'atlas');
      release = 'v2.4.0';
      files.push(...required.map(field => field === 'sbom' ? 'atlas-gateway.cdx.json' : 'atlas-gateway.jar'));
    } else {
      if (!p?.releases.includes(release)) return fail('Tạo hoặc chọn release trước khi lưu bản nháp.');
      for (const field of required) {
        const file = form.elements[field].files[0];
        const extension = field === 'sbom' ? '.json' : '.jar';
        if (!file || !file.name.toLowerCase().endsWith(extension)) return fail(`Vui lòng chọn tệp ${extension} cho chế độ này.`);
        files.push(file.name);
      }
    }
    const a = {id: uuid(), projectId: p.id, release, mode, engine: fields.get('engine'), policy: fields.get('policy'),
      example, files, workflow: fields.get('workflow'), review: {}, events: []};
    if (example && a.policy === 'auto') {
      activeProposals(a).filter(p => p.confidence === 'high' && p.version).forEach(p => {
        applyDecision(a, p.id, {action: 'accept', version: p.version, note: 'Áp dụng tự động trong bộ mẫu.', evidence: ''});
      });
    }
    state.analyses.push(a);
    openAnalysis(a.id, 'overview');
    notify(example ? 'Đã mở phân tích mẫu.' : 'Đã lưu bản nháp cục bộ.');
  }

  function issues(items) {
    return items.flatMap(c => {
      const rows = [];
      if (!c.version) rows.push([c, 'Thiếu version', 'Chưa có phiên bản cụ thể để quét advisory.']);
      if (!c.purl) rows.push([c, 'Thiếu PURL', 'Chưa có định danh Maven có thể kiểm tra.']);
      if (!c.parent) rows.push([c, 'Thiếu quan hệ', 'Chưa có thông tin đường dẫn từ root trong bộ mẫu.']);
      if (c.id === 'log' && c.version === '2.14.1' && analysis().mode !== 'sbom-only') {
        rows.push([c, 'Mâu thuẫn artifact', 'Tọa độ khai báo khác với checksum JAR mẫu.']);
      }
      return rows;
    });
  }

  function filteredTable(headers, rows, label, filter, index, extraFilter = '') {
    return `<div data-filter-table data-filter-index="${index}"><div class="toolbar card-head">${search('query', 'Tìm component hoặc advisory')}${filter}${extraFilter}</div>${table(headers, rows, label)}<p class="empty" data-empty-filter ${rows.length ? 'hidden' : ''}>Không có mục phù hợp.</p></div>`;
  }

  function audit() {
    const a = analysis();
    if (!a?.example) return demoRequired('Kiểm định SBOM');
    const model = compare(a, view.target);
    const audited = model.before || model.after;
    const findings = issues(audited);
    const ready = audited.filter(isReady).length;
    return pageHead('Kiểm định SBOM', contextName(), link('Mở Recovery →', 'recovery')) +
      `<div class="grid metrics">${metric('▤', 'Component kiểm định', audited.length, model.before ? 'SBOM gốc' : 'Inventory mẫu')}
      ${metric('✓', 'Đủ dữ liệu để quét', ready, `${Math.round(ready / audited.length * 100)}% component`, 'green')}
      ${metric('◌', 'Thiếu phiên bản', audited.filter(c => !c.version).length, 'Cần xác định phiên bản', 'amber')}
      ${metric('◇', 'Thiếu định danh', audited.filter(c => !c.purl).length, 'Cần bổ sung PURL', 'red')}</div>` +
      card('Vấn đề cần kiểm tra', 'Phát hiện minh họa trên snapshot đầu vào', filteredTable(['Component', 'Loại', 'Chi tiết', ''],
        findings.map(([c, type, detail]) => [`<strong>${c.name}</strong>`, pill(type, 'amber'), detail,
          activeProposals().some(p => p.component === c.id) ? btn('Bằng chứng', 'evidence', activeProposals().find(p => p.component === c.id).id, 'quiet concise') : '—']),
        'Vấn đề SBOM', select('filter', [['', 'Tất cả vấn đề'], ...[...new Set(findings.map(([, type]) => type))].map(t => [t, t])], '', 'Lọc loại vấn đề'), 1));
  }

  function recovery() {
    const a = analysis();
    if (!a?.example) return demoRequired('Khôi phục SBOM');
    const rows = activeProposals().map(p => {
      const decision = a.review[p.id];
      return [
        `<strong>${getComponent(p.component).name}</strong><span class="subline">${p.title}</span>`,
        escape(p.before), decision?.version ? `<code>${escape(decision.version)}</code>` :
          p.version ? `<code>${p.version}</code>` : pill('Nhiều ứng viên', 'amber'),
        badge(confidence, p.confidence), pill(decision ? actionNames[decision.action] : 'Đang chờ',
          decision?.action === 'accept' || decision?.action === 'edit' ? 'green' : 'neutral'),
        btn('Mở đề xuất', 'evidence', p.id, 'concise'),
      ];
    });
    return pageHead('Khôi phục SBOM', contextName(), btn('↓ Xuất kết quả', 'exports')) +
      card('Đề xuất khôi phục', a.mode === 'sbom-only' ? 'Nguồn bằng chứng từ metadata SBOM mẫu' : engineNames[a.engine] + ' · Kho fingerprint mẫu',
        filteredTable(['Component', 'Ban đầu', 'Đề xuất', 'Tin cậy', 'Quyết định', ''], rows, 'Đề xuất khôi phục',
          select('filter', [['', 'Mọi quyết định'], ['Đang chờ','Đang chờ'], ...Object.entries(actionNames).filter(([key]) => key !== 'undo').map(([, label]) => [label,label])], '', 'Lọc quyết định'), 4,
          select('filter-confidence', [['', 'Mọi mức tin cậy'], ['Cao', 'Chỉ độ tin cậy cao']], '', 'Lọc độ tin cậy'))) +
      `<div class="section-gap">${card('Lịch sử kiểm duyệt', '', historyTable(a))}</div>`;
  }

  function candidateMatrix(p) {
    const results = candidateResults(p);
    if (!results.length || p.version) return '';
    return `<section><h3>Đánh giá theo ứng viên</h3>${table(['Advisory', ...results[0].plausible.map(c => c.version), 'Kết luận'],
      results.map(r => [`<code>${r.advisory.id}</code>`, ...r.outcomes.map(affected => affected ? pill('Ảnh hưởng', 'amber') : pill('Không khớp', 'neutral')),
        badge(impact, r.status)]), 'Ma trận phiên bản và advisory')}</section>`;
  }

  function evidencePanel(id) {
    const a = analysis();
    const p = activeProposals(a).find(p => p.id === id);
    if (!p) return;
    const decision = a.review[id];
    const component = getComponent(p.component);
    showDialog(component.name, `<div class="toolbar">${badge(confidence, p.confidence)}${pill(p.source === 'artifact' ? engineNames[a.engine] : 'Metadata SBOM', 'neutral')}
      ${decision ? pill(actionNames[decision.action], 'green') : pill('Đang chờ', 'neutral')}</div>
      <div class="callout">${p.summary}</div><dl class="dl"><dt>Ban đầu</dt><dd>${p.before}</dd><dt>Đề xuất</dt><dd>${p.version || 'Cần chọn phiên bản'}</dd></dl>
      <section><h3>Ứng viên phiên bản</h3>${table(['Version', 'Mức tin cậy', 'Class khớp', 'Lý do'], p.candidates.map(c =>
        [`<code>${c.version}</code>`, badge(confidence,c.confidence), c.matches || '—', `${c.excluded ? pill('Đã loại', 'neutral') + ' ' : ''}${c.reason}`]), 'Ứng viên phiên bản')}</section>
      <section><h3>Bằng chứng</h3>${p.evidence.map(e => rowDetail(e.name, e.detail, pill(e.type, 'neutral'))).join('')}</section>
      ${candidateMatrix(p)}
      <form data-form="decision" data-id="${p.id}" class="form-row">
        <div class="form-grid"><label class="field"><span class="field-label">Version khi Edit</span><input name="version" maxlength="100" placeholder="VD 2.8.8" value="${escape(decision?.version || p.version || '')}"></label>
        <label class="field"><span class="field-label">Bằng chứng bổ sung</span><input name="evidence" maxlength="500" placeholder="Tham chiếu hoặc quan sát" value="${escape(decision?.evidence || '')}"></label></div>
        <label class="field"><span class="field-label">Ghi chú</span><textarea name="note" maxlength="1000" rows="2" placeholder="Lý do kiểm duyệt">${escape(decision?.note || '')}</textarea></label>
        <p class="callout warning" role="alert" data-error hidden></p>
        <div class="actions"><button class="button primary" name="action" value="accept" ${p.version ? '' : 'disabled'}>Accept</button><button class="button" name="action" value="edit">Edit</button><button class="button" name="action" value="defer">Defer</button><button class="button danger" name="action" value="reject">Reject</button>
        ${decision ? btn('Hoàn tác', 'undo', p.id) : ''}</div>
      </form>`);
  }

  function applyDecision(a, id, decision) {
    const old = a.review[id] || null;
    if (decision) a.review[id] = decision;
    else delete a.review[id];
    a.events.push({id, old, decision, action: decision?.action || 'undo', time: new Date().toISOString()});
  }

  function historyTable(a) {
    if (!a?.events?.length) return '<p class="empty">Chưa có quyết định ở phân tích này.</p>';
    return table(['Revision', 'Component', 'Quyết định', 'Ghi chú'], a.events.map((event, index) => ({event, index})).reverse()
      .map(({event, index}) => [`<strong>r${index + 1}</strong><span class="subline">${formatTime(event.time)}</span>`,
        getComponent(proposals.find(p => p.id === event.id).component).name, pill(actionNames[event.action], 'neutral'),
        `<div class="decision-note">${escape(event.decision?.note || '—')}${event.decision?.evidence ? `<span class="subline">${escape(event.decision.evidence)}</span>` : ''}</div>`]), 'Lịch sử kiểm duyệt');
  }

  function formatTime(date) {
    return new Intl.DateTimeFormat('vi-VN', {dateStyle: 'short', timeStyle: 'short'}).format(new Date(date));
  }

  function vulnerabilities() {
    const a = analysis();
    if (!a?.example) return demoRequired('Tác động lỗ hổng');
    const model = compare(a, view.target);
    const rows = model.findings.map(f => [
      `<code>${f.advisory.id}</code>`, getComponent(f.advisory.component).name,
      pill(f.advisory.severity, severityColors[f.advisory.severity]), badge(impact, f.status),
      `<code>${escape(f.before || '—')}</code> → <code>${escape(f.after || '—')}</code><span class="subline">${f.reason}</span>`,
      btn('Chi tiết', 'advisory', f.advisory.id, 'quiet concise'),
    ]);
    rows.push(...model.candidateGroups.flatMap(p => candidateResults(p).map(r => [
      `<code>${r.advisory.id}</code>`, getComponent(p.component).name,
      pill(r.advisory.severity, severityColors[r.advisory.severity]), badge(impact, r.status),
      r.plausible.map(candidate => `<code>${candidate.version}</code>`).join(' · '), btn('Ma trận', 'evidence', p.id, 'quiet concise'),
    ])));
    rows.push(...model.after.filter(c => !isReady(c) && !model.candidateGroups.some(p => p.component === c.id)).map(c => [
      '—', escape(c.name), '—', badge(impact, 'unassessed'), c.purl ? 'Thiếu phiên bản chính xác.' : 'Thiếu định danh Maven.', '—',
    ]));
    return pageHead('Tác động lỗ hổng', contextName() + ' · Snapshot OSV Maven mẫu', revisionSwitch() + btn('↓ Xuất báo cáo', 'exports')) +
      `<div class="grid metrics">${metric('⇤', 'Phát hiện trên SBOM gốc', model.before ? model.oldMatches.size : '—', model.before ? 'Cặp component–advisory' : 'Chưa có SBOM gốc')}
      ${metric('⇥', 'Phát hiện sau khôi phục', model.newMatches.size, 'Cặp component–advisory', 'green')}
      ${metric('+', 'Phát hiện mới', model.before ? model.findings.filter(f => f.status === 'new').length : '—', 'Cần đối chiếu với bằng chứng', 'amber')}
      ${metric('◇', 'Chưa đủ định danh để quét', model.after.filter(c => !isReady(c)).length, 'Component trong phiên bản đang xem', 'red')}</div>` +
      card('Kết quả đối chiếu', 'Kết quả mẫu theo version và theo ứng viên', filteredTable(['Advisory', 'Component', 'Mức độ', 'Trạng thái', 'Gốc và sau khôi phục', ''],
        rows, 'Kết quả lỗ hổng', select('filter', [['', 'Mọi trạng thái'], ...Object.values(impact).map(([label]) => [label, label])], '', 'Lọc trạng thái'), 3));
  }

  function advisoryPanel(id) {
    const a = advisories.find(item => item.id === id);
    if (!a || !analysis()?.example) return;
    const component = getComponent(a.component);
    const current = inventory(analysis(), view.target).find(c => c.id === a.component);
    const evaluation = !isReady(current) ? 'Chưa đánh giá' : a.versions.includes(current.version) ? 'Có khớp dữ liệu mẫu' : 'Không khớp dữ liệu mẫu';
    showDialog(a.id, `<div class="toolbar">${pill(a.severity, severityColors[a.severity])}${pill('Advisory minh họa', 'neutral')}</div><h3>${a.title}</h3>
      <dl class="dl"><dt>Component</dt><dd>${component.name}</dd><dt>Phiên bản đang xem</dt><dd>${escape(current?.version || 'Chưa xác định')}</dd>
      <dt>Đối chiếu version</dt><dd>${evaluation}</dd><dt>Hiện diện mã liên quan</dt><dd>Chưa phân tích</dd><dt>Bằng chứng bản vá</dt><dd>Chưa phân tích</dd>
      <dt>Reachability</dt><dd>Chưa phân tích</dd><dt>Khả năng khai thác</dt><dd>Chưa kết luận</dd></dl>
      <div class="actions">${link('Đường dẫn phụ thuộc', 'dependencies')}${link('Xem hướng xử lý', 'remediation')}</div>`);
  }

  function dependencies() {
    const a = analysis();
    if (!a?.example) return demoRequired('Khám phá phụ thuộc');
    return pageHead('Khám phá phụ thuộc', contextName(), revisionSwitch()) +
      `<div class="grid two">${card('Đồ thị phụ thuộc', 'Chọn component để xem đường dẫn', `<div class="toolbar card-head">${search('graph-query', 'Tìm component')}${select('graph-filter',
        [['', 'Mọi mức độ'], ...Object.keys(severityColors).map(s => [s, s])], '', 'Lọc mức độ')}</div><div id="dependency-tree"></div>`)}
        ${card('Chi tiết component', '', '<div id="dependency-detail"></div>')}</div>`;
  }

  function pathsTo(items, id) {
    const index = new Map(items.map(c => [c.id, c]));
    const ancestors = [];
    const seen = new Set();
    for (let current = index.get(id); current && !seen.has(current.id); current = index.get(current.parent)) {
      seen.add(current.id);
      ancestors.unshift(current);
    }
    return ancestors;
  }

  function graphContents() {
    const tree = document.querySelector('#dependency-tree');
    if (!tree) return;
    const a = analysis();
    const items = inventory(a, view.target);
    const matches = exactMatches(items);
    const query = main.querySelector('[name=graph-query]').value.trim().toLowerCase();
    const severity = main.querySelector('[name=graph-filter]').value;
    const filtered = items.filter(c => c.name.toLowerCase().includes(query) &&
      (!severity || matches.some(a => a.component === c.id && a.severity === severity)));
    const allowed = new Set(filtered.flatMap(c => pathsTo(items, c.id).map(parent => parent.id)));
    function branch(parent, seen) {
      const children = items.filter(c => c.parent === parent && allowed.has(c.id) && !seen.has(c.id));
      if (!children.length) return '';
      return `<ul class="graph-list">${children.map(c => `<li><div class="graph-node">${btn(c.name, 'dependency', c.id, 'quiet concise')}
        ${c.id === hidden.id ? pill(c.confirmed ? 'Khôi phục' : 'Đề xuất bổ sung', 'green') : ''}${c.scope === 'inferred' ? pill('Suy luận') : ''}
        ${matches.filter(a => a.component === c.id).slice(0, 1).map(a => pill(a.severity, severityColors[a.severity])).join('')}</div>${branch(c.id, new Set([...seen, c.id]))}</li>`).join('')}</ul>`;
    }
    tree.innerHTML = filtered.length ? `<h3>${escape(project().name)}</h3>${branch('root', new Set())}
      ${filtered.some(c => !c.parent) ? '<p class="muted">Chưa xác định đường dẫn</p>' + branch(null, new Set()) : ''}` : '<p class="empty">Không có component phù hợp.</p>';
    const current = items.find(c => c.id === view.selectedDependency && allowed.has(c.id)) || filtered[0];
    const detail = document.querySelector('#dependency-detail');
    if (!current) {
      detail.innerHTML = '<p class="empty">Chọn component để xem chi tiết.</p>';
      return;
    }
    const ancestry = pathsTo(items, current.id);
    const edge = {direct: 'Trực tiếp · khai báo', transitive: 'Bắc cầu · khai báo', inferred: 'Cạnh suy luận', unknown: 'Chưa xác định'};
    detail.innerHTML = `<h3>${current.name}</h3><div class="path" aria-label="Đường dẫn phụ thuộc">${ancestry[0].parent === 'root' ? `<span>${escape(project().name)}</span> → ` : ''}
      ${ancestry.map(c => `<span>${c.name}</span>`).join(' → ')}</div><dl class="dl"><dt>Quan hệ</dt><dd>${edge[current.scope]}</dd>
      <dt>PURL</dt><dd><code>${escape(current.purl || 'Chưa có')}</code></dd><dt>Version</dt><dd>${escape(current.version || 'Chưa xác định')}</dd></dl>`;
  }

  function remediation() {
    const a = analysis();
    if (!a?.example) return demoRequired('Hướng xử lý');
    const items = inventory(a, view.target);
    const matches = exactMatches(items);
    return pageHead('Hướng xử lý', contextName() + ' · Đề xuất từ advisory minh họa', revisionSwitch()) +
      `<div class="stack">${matches.map(advisory => {
        const c = items.find(c => c.id === advisory.component);
        const parent = items.find(p => p.id === c.parent);
        const guidance = parent ? `Kiểm tra bản phát hành của ${parent.name} sử dụng phiên bản đã vá của ${c.name}.` : `Kiểm tra nâng cấp ${c.name} lên phiên bản đã vá.`;
        return card(c.name, advisory.id, `<p>${guidance}</p><dl class="dl section-gap"><dt>Phiên bản hiện tại</dt><dd><code>${escape(c.version)}</code></dd><dt>Bản vá theo advisory mẫu</dt><dd><code>${advisory.fixed}</code></dd>
          <dt>Ràng buộc build</dt><dd>Chưa xác minh</dd><dt>Tương thích sau nâng cấp</dt><dd>Chưa xác minh</dd></dl>
          <div class="actions section-gap">${btn('Mở advisory mẫu', 'advisory', advisory.id, 'quiet concise')}${btn('Xem đường dẫn', 'dependency-route', c.id, 'quiet concise')}</div>`, pill(advisory.severity, severityColors[advisory.severity]));
      }).join('') || '<p class="empty">Chưa có advisory khớp phiên bản đang xem.</p>'}</div>`;
  }

  function releaseChanges() {
    const older = new Map(previous.map(c => [c.id, c]));
    const newer = new Map(components.map(c => [c.id, c]));
    const rows = [];
    for (const id of new Set([...older.keys(), ...newer.keys()])) {
      const before = older.get(id);
      const after = newer.get(id);
      if (before && after && before.version === after.version) continue;
      const type = !before ? 'Đã thêm' : !after ? 'Đã bỏ' : !after.version ? 'Mất version' : 'Đổi version';
      rows.push([(after || before).name, escape(before?.version || '—'), escape(after?.version || '—'), pill(type, type === 'Mất version' ? 'amber' : 'neutral')]);
    }
    return table(['Component', 'v2.3.1', 'v2.4.0', 'Thay đổi'], rows, 'So sánh release');
  }

  function history() {
    const p = project();
    const analyses = state.analyses.filter(a => a.projectId === p.id).slice().reverse();
    const oldMatches = exactMatches(previous);
    const newMatches = exactMatches(components);
    const difference = (left, right) => left.filter(item => !right.some(other => other.id === item.id))
      .map(item => item.id).join(', ') || '—';
    return pageHead('Lịch sử phân tích', contextName()) + `<div class="stack">${card('Các lượt phân tích', '', analyses.length ?
      table(['Release', 'Nguồn', 'Chế độ', 'Trạng thái', ''], analyses.map(a => [
        escape(a.release), escape(a.files.join(' + ')), modes[a.mode][0], pill(a.example ? 'Phân tích mẫu' : 'Bản nháp', 'neutral'),
        btn('Mở', 'open-analysis', a.id, 'quiet concise'),
      ]), 'Các lượt phân tích') : '<p class="empty">Chưa có lượt phân tích.</p>')}
      ${card('Lịch sử kiểm duyệt', 'Theo lượt phân tích đang mở', historyTable(analysis()))}
      ${p.id === 'atlas' ? card('So sánh hai release mẫu', 'v2.3.1 → v2.4.0 · Cùng dữ liệu advisory Maven mẫu', releaseChanges() +
        `<dl class="dl chart-foot"><dt>Đủ dữ liệu để quét</dt><dd>${previous.filter(isReady).length}/${previous.length} → ${components.filter(isReady).length}/${components.length}</dd>
        <dt>Advisory mới khớp</dt><dd>${difference(newMatches, oldMatches)}</dd><dt>Advisory không còn khớp</dt><dd>${difference(oldMatches, newMatches)}</dd></dl>`) : ''}</div>`;
  }

  function researchLab() {
    const methodOptions = [...Object.entries(engineNames), ['exact', 'Containment đầy đủ']];
    return pageHead('Research Lab', 'Đối chiếu phương pháp trên bộ mẫu có nhãn.') +
      `<div class="stack">${card('Cấu hình thí nghiệm', '', `<form data-form="lab" class="form-row"><div class="form-grid">
        <label class="field"><span class="field-label">Dataset</span>${select('dataset', [['labeled','Mẫu biến thể Java có nhãn'], ['unlabeled','Mẫu chưa có ground truth']], view.lab?.dataset || 'labeled')}</label>
        <label class="field"><span class="field-label">Thuật toán</span>${select('method', methodOptions, view.lab?.method || 'jnorm')}</label>
        <label class="field"><span class="field-label">Baseline</span>${select('baseline', methodOptions, view.lab?.baseline || 'exact')}</label></div>
        <div class="actions"><button class="button primary">Chạy mô phỏng</button></div></form>`)}
        ${card('Kết quả đối chiếu', 'Dữ liệu điểm minh họa', labResults(), view.lab ? btn('↓ Xuất JSON', 'lab-export') : '')}</div>`;
  }

  function labMetrics() {
    if (view.lab.dataset === 'unlabeled') return [];
    const datasets = {
      raw: ['rebundle', 'relocate', 'subset', 'nhiễu'],
      jnorm: ['rebundle', 'relocate', 'subset', 'recompile'],
      exact: ['rebundle', 'relocate'],
    };
    const truth = new Set(['rebundle', 'relocate', 'subset', 'recompile']);
    const exactVersions = {
      raw: ['rebundle', 'relocate'],
      jnorm: ['rebundle', 'relocate', 'recompile'],
      exact: ['rebundle', 'relocate'],
    };
    const advisoryTruth = new Set(['rebundle', 'subset']);
    const advisoryPredictions = {raw: ['rebundle'], jnorm: ['rebundle', 'subset'], exact: ['rebundle']};
    return [view.lab.method, view.lab.baseline].map(method => {
      const hits = datasets[method].filter(sample => truth.has(sample)).length;
      const precision = hits / datasets[method].length;
      const recall = hits / truth.size;
      return {
        method,
        precision,
        recall,
        f1: 2 * precision * recall / (precision + recall),
        versionAccuracy: exactVersions[method].filter(sample => truth.has(sample)).length / truth.size,
        advisoryRecall: advisoryPredictions[method].filter(sample => advisoryTruth.has(sample)).length / advisoryTruth.size,
        missed: [...truth].filter(sample => !datasets[method].includes(sample)),
        extra: datasets[method].filter(sample => !truth.has(sample)),
      };
    });
  }

  function labResults() {
    if (!view.lab) return '<p class="empty">Chọn dataset và chạy mô phỏng để xem kết quả.</p>';
    const metrics = labMetrics();
    if (!metrics.length) return '<p class="callout">Dataset chưa có ground truth phù hợp để tính Precision, Recall và F1.</p>';
    return table(['Phương pháp', 'Precision', 'Recall', 'F1', 'Version accuracy', 'Advisory recall', 'Bỏ sót', 'Dự đoán dư'], metrics.map(row => [
      engineNames[row.method] || 'Containment đầy đủ', row.precision.toFixed(2), row.recall.toFixed(2),
      row.f1.toFixed(2), row.versionAccuracy.toFixed(2), row.advisoryRecall.toFixed(2), row.missed.join(', ') || '—', row.extra.join(', ') || '—',
    ]), 'Kết quả thí nghiệm minh họa') + '<p class="chart-foot">Thời gian chạy JVM và chi phí LLM sẽ có khi kết nối runner nghiên cứu.</p>';
  }

  function settings() {
    return pageHead('Settings', 'Cấu hình mặc định của workspace cục bộ.') +
      `<div class="stack">${card('Khôi phục', '', `<form data-form="settings" class="form-row"><div class="form-grid">
        <label class="field"><span class="field-label">Core mặc định</span>${select('engine', Object.entries(engineNames), state.settings.engine)}</label>
        <label class="field"><span class="field-label">Chính sách áp dụng</span>${select('policy', [['review','Review thủ công'], ['auto','Tự động với bằng chứng mạnh']], state.settings.policy)}</label>
        </div><div class="actions"><button class="button primary">Lưu cài đặt</button></div></form>`)}
        ${card('Nguồn dữ liệu', '', `<dl class="dl"><dt>Snapshot advisory</dt><dd>OSV Maven mẫu · advisory DEMO</dd>
        <dt>Registry Maven</dt><dd>Chưa kết nối</dd><dt>Fingerprint runtime</dt><dd>Minh họa kết quả hash byte và jNorm</dd>
        <dt>Trạng thái lưu</dt><dd>Project, cấu hình và quyết định của bản mẫu lưu trong trình duyệt.</dd></dl>`)}</div>`;
  }

  function exportPanel() {
    if (!analysis()?.example) return;
    showDialog('Xuất dữ liệu mẫu', `<p class="callout">CycloneDX lấy từ bản đã duyệt. Báo cáo advisory lấy từ phiên bản đang xem.</p>
      <div class="form-row">${btn('CycloneDX JSON · Đã duyệt', 'download', 'cyclonedx')}${btn('Advisory CSV', 'download', 'csv')}
      ${btn('Advisory JSON', 'download', 'findings')}${btn('Báo cáo kiểm định HTML', 'download', 'html')}${btn('Bằng chứng và lịch sử JSON', 'download', 'review')}</div>`);
  }

  function saveFile(name, content, type) {
    const url = URL.createObjectURL(new Blob([content], {type}));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = name;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    notify('Đã chuẩn bị tệp tải xuống.');
  }

  function uuid() {
    return crypto.randomUUID?.() || '10000000-1000-4000-8000-100000000000'.replace(/[018]/g,
      value => (Number(value) ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> Number(value) / 4).toString(16));
  }

  function cycloneDx(a) {
    const items = inventory(a, 'approved');
    const dependencyMap = new Map();
    for (const c of items.filter(c => c.parent)) {
      const children = dependencyMap.get(c.parent) || [];
      children.push(c.id);
      dependencyMap.set(c.parent, children);
    }
    return {
      bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + uuid(), version: 1,
      metadata: {
        component: {type: 'application', name: project().name, version: a.release, 'bom-ref': 'root'},
        properties: [{name: 'sbom-studio:source', value: 'illustrative-fixture'}],
      },
      components: items.map(c => ({
        type: c.type, name: c.name, 'bom-ref': c.id, ...(c.group ? {group: c.group} : {}),
        ...(c.version ? {version: c.version} : {}), ...(c.purl ? {purl: c.purl} : {}),
      })),
      dependencies: [...dependencyMap].map(([ref, dependsOn]) => ({ref, dependsOn})),
    };
  }

  function reportRows(a) {
    const model = compare(a, view.target);
    return [
      ...model.findings.map(f => ({advisory: f.advisory.id, component: getComponent(f.advisory.component).name, severity: f.advisory.severity,
        status: impact[f.status][0], before: f.before || '', after: f.after || '', reason: f.reason})),
      ...model.candidateGroups.flatMap(p => candidateResults(p).map(r => ({advisory: r.advisory.id, component: getComponent(p.component).name,
        severity: r.advisory.severity, status: impact[r.status][0], before: '', after: r.plausible.map(c => c.version).join(' | '),
        reason: r.plausible.map((c, index) => c.version + (r.outcomes[index] ? ' khớp' : ' không khớp')).join(' | ')}))),
      ...model.after.filter(c => !isReady(c) && !model.candidateGroups.some(p => p.component === c.id)).map(c =>
        ({advisory: '', component: c.name, severity: '', status: impact.unassessed[0], before: '', after: c.version || '',
          reason: c.purl ? 'Thiếu phiên bản chính xác' : 'Thiếu định danh Maven'})),
    ];
  }

  function exportData(type) {
    const a = analysis();
    if (!a?.example) return;
    const prefix = 'sbom-studio-demo';
    const json = (name, payload) => saveFile(prefix + name + '.json', JSON.stringify(payload, null, 2), 'application/json');
    if (type === 'cyclonedx') return json('.cdx', cycloneDx(a));
    if (type === 'review') return json('-review', {source: 'illustrative-fixture', revision: a.events.length, proposals: activeProposals(a), decisions: a.review, history: a.events});
    if (type === 'findings') return json('-advisories', {source: 'illustrative-fixture', snapshot: 'demo-maven', target: view.target, revision: a.events.length, findings: reportRows(a)});
    if (type === 'csv') {
      const columnNames = ['advisory', 'component', 'severity', 'status', 'before', 'after', 'reason'];
      const cell = value => '"' + (/^[=+@-]/.test(value) ? "'" : '') + value.replaceAll('"','""') + '"';
      const content = [columnNames.join(','), ...reportRows(a).map(row => columnNames.map(name => cell(row[name])).join(','))];
      return saveFile(prefix + '-advisories.csv', '\uFEFF' + content.join('\r\n'), 'text/csv;charset=utf-8');
    }
    const audited = inventory(a, 'before') || inventory(a, view.target);
    const auditRows = issues(audited).map(([c, kind, detail]) => [escape(c.name), escape(kind), escape(detail)]);
    saveFile(prefix + '-audit.html', `<!doctype html><html lang="vi"><meta charset="utf-8"><title>Báo cáo kiểm định SBOM mẫu</title><style>body{font:16px system-ui;margin:2rem}table{border-collapse:collapse}td,th{border:1px solid #aaa;padding:.65rem;text-align:left}</style>
      <h1>Báo cáo kiểm định SBOM mẫu</h1><p>${contextName()} · ${audited.filter(isReady).length}/${audited.length} component đủ dữ liệu để quét.</p>
      ${table(['Component','Vấn đề','Chi tiết'], auditRows, 'Vấn đề SBOM')}</html>`, 'text/html;charset=utf-8');
  }

  function showDialog(title, content) {
    if (!dialog.open) dialogTrigger = document.activeElement;
    dialog.innerHTML = `<header class="dialog-head"><h2 id="dialog-title">${escape(title)}</h2><button class="icon-button dialog-close" type="button" data-action="close" aria-label="Đóng">×</button></header><div class="dialog-body">${content}</div>`;
    if (!dialog.open) dialog.showModal();
  }

  function itemForm(kind, id) {
    const addingRelease = kind === 'release';
    const p = state.projects.find(p => p.id === id);
    showDialog(addingRelease ? 'Thêm release' : 'Tạo project',
      `<form data-form="${kind}" data-id="${id}" class="form-row">
        <label class="field"><span class="field-label">${addingRelease ? 'Phiên bản của ' + escape(p.name) : 'Tên project'}</span><input name="name" required maxlength="80" autocomplete="off"></label>
        <p class="callout warning" data-error role="alert" hidden></p><div class="actions"><button class="button primary">${addingRelease ? 'Thêm release' : 'Tạo project'}</button></div></form>`);
  }

  function openAnalysis(id, route = 'overview') {
    const a = state.analyses.find(a => a.id === id);
    if (!a) return;
    state.projectId = a.projectId;
    state.analysisId = id;
    view.target = 'preview';
    view.newRelease = null;
    persist();
    navigate(route);
  }

  function navigate(route) {
    if (location.hash !== '#' + route) location.hash = route;
    else render();
  }

  function beforeAfter() {
    const a = analysis();
    if (!a?.example) return demoRequired('SBOM & Quét lỗ hổng: Trước vs Sau');
    const model = compare(a, view.target);
    const beforeItems = model.before || [];
    const afterItems = model.after || [];
    const beforeIds = new Set(beforeItems.map(c => c.id));
    const beforeMatches = exactMatches(beforeItems);
    const afterMatches = exactMatches(afterItems);
    return pageHead('SBOM & Quét lỗ hổng: Trước vs Sau', contextName(), revisionSwitch() + btn('↓ Xuất báo cáo', 'exports')) +
      `<div class="grid metrics">
        ${metric('▤', 'Component Trước → Sau', `${beforeItems.length} → ${afterItems.length}`, `+${afterItems.filter(c => !beforeIds.has(c.id)).length} thành phần mới`)}
        ${metric('⇤', 'Lỗ hổng trước khôi phục', beforeMatches.length, 'Quét trên SBOM gốc', 'amber')}
        ${metric('⇥', 'Lỗ hổng sau khôi phục', afterMatches.length, 'Quét trên SBOM sau khôi phục', 'red')}
        ${metric('+', 'Phát hiện mới', model.findings.filter(f => f.status === 'new').length, 'Lỗ hổng từng bị bỏ sót', 'green')}
      </div>
      <div class="compare-grid">
        <div class="compare-pane before">${card('SBOM TRƯỚC khi khôi phục', `${beforeItems.length} component`, beforeItems.length ? table(['Component', 'Version', 'PURL'], beforeItems.map(c => [`<strong>${escape(c.name)}</strong>`, `<code>${escape(c.version || '—')}</code>`, `<code>${escape(c.purl || '—')}</code>`])) : '<p class="empty">Không có SBOM gốc.</p>')}</div>
        <div class="compare-pane after">${card('SBOM SAU khi khôi phục', `${afterItems.length} component`, table(['Component', 'Version', 'Thay đổi'], afterItems.map(c => [`<strong>${escape(c.name)}</strong>`, `<code>${escape(c.version || '—')}</code>`, !beforeIds.has(c.id) ? pill('Mới khôi phục', 'green') : pill('Giữ nguyên', 'neutral')])))}</div>
      </div>
      <div class="compare-grid section-gap">
        <div class="compare-pane before">${card('Quét lỗ hổng TRƯỚC khi khôi phục', `${beforeMatches.length} phát hiện`, beforeMatches.length ? table(['Advisory', 'Component', 'Mức độ'], beforeMatches.map(m => [`<code>${m.id}</code>`, escape(getComponent(m.component).name), pill(m.severity, severityColors[m.severity])])) : '<p class="empty">0 phát hiện trên SBOM gốc.</p>')}</div>
        <div class="compare-pane after">${card('Quét lỗ hổng SAU khi khôi phục', `${afterMatches.length} phát hiện`, afterMatches.length ? table(['Advisory', 'Component', 'Mức độ', 'So với trước'], afterMatches.map(m => [`<code>${m.id}</code>`, escape(getComponent(m.component).name), pill(m.severity, severityColors[m.severity]), model.oldMatches.has(m.id) ? pill('Không đổi', 'neutral') : pill('Mới phát hiện', 'green')])) : '<p class="empty">0 phát hiện.</p>')}</div>
      </div>`;
  }

  function jarExplorer() {
    return pageHead('Cấu trúc thư mục JAR', contextName()) +
      card('Khám phá file JAR', '', '<p class="empty">Chạy SBOM Studio bằng dịch vụ cục bộ (<code>python -m studio</code>) và tải tệp <code>.jar</code> để duyệt cây thư mục, kiểm tra <code>META-INF/pom.properties</code>, nhận diện package bị relocate và giải mã bytecode <code>.class</code>.</p>');
  }

  const screens = {
    overview, projects, new: newAnalysis, 'before-after': beforeAfter, 'jar-explorer': jarExplorer, audit, recovery, dependencies,
    vulnerabilities, remediation, history, lab: researchLab, settings,
  };

  function toggleMenu(open) {
    document.body.classList.toggle('menu-open', open);
    const button = document.querySelector('#menu-toggle');
    button.setAttribute('aria-expanded', String(open));
    button.setAttribute('aria-label', open ? 'Đóng menu' : 'Mở menu');
  }

  function render(focus = false) {
    const route = currentPage();
    if (dialog.open) dialog.close();
    toggleMenu(false);
    updateNavigation(route);
    main.innerHTML = screens[route]();
    document.title = routeNames[route] + ' · SBOM Studio';
    if (route === 'new') changeNewMode(main.querySelector('#analysis-form'));
    if (route === 'dependencies') graphContents();
    if (focus) {
      window.scrollTo(0, 0);
      main.focus();
    }
  }

  function filterRows(container) {
    const query = container.querySelector('[name=query]').value.trim().toLowerCase();
    const filter = container.querySelector('[name=filter]').value;
    const certainty = container.querySelector('[name=filter-confidence]')?.value;
    const column = Number(container.dataset.filterIndex);
    let count = 0;
    for (const row of container.querySelectorAll('tbody tr')) {
      row.hidden = !row.textContent.toLowerCase().includes(query) ||
        (filter !== '' && row.cells[column].textContent.trim() !== filter) ||
        Boolean(certainty && row.cells[3].textContent.trim() !== certainty);
      if (!row.hidden) count++;
    }
    container.querySelector('[data-empty-filter]').hidden = count > 0;
  }

  function undoDecision(id) {
    const a = analysis();
    const undone = new Set(a.events.filter(e => e.action === 'undo').map(e => e.undoes));
    const index = a.events.findLastIndex((e, i) => e.action !== 'undo' && e.id === id && !undone.has(i));
    if (index === -1) return;
    const restored = a.events[index].old;
    if (restored) a.review[id] = restored;
    else delete a.review[id];
    a.events.push({id, action: 'undo', undoes: index, decision: restored, time: new Date().toISOString()});
    persist();
    render();
    notify('Đã tạo revision hoàn tác.');
  }

  const actions = {
    close: () => dialog.close(),
    exports: exportPanel,
    download: exportData,
    advisory: advisoryPanel,
    evidence: evidencePanel,
    undo: undoDecision,
    'project-form': () => itemForm('project', ''),
    'release-form': id => itemForm('release', id),
    'open-analysis': openAnalysis,
    'run-sample': () => saveAnalysis(document.querySelector('#analysis-form'), true),
    example: () => openAnalysis('demo'),
    'new-for': value => {
      const [id, release] = JSON.parse(value);
      state.projectId = id;
      state.analysisId = null;
      view.newRelease = release;
      persist();
      navigate('new');
    },
    dependency: id => {
      view.selectedDependency = id;
      graphContents();
      main.querySelector(`[data-action=dependency][data-value="${id}"]`)?.focus();
    },
    'dependency-route': id => {
      view.selectedDependency = id;
      navigate('dependencies');
    },
    'lab-export': () => saveFile('sbom-studio-research-demo.json', JSON.stringify({
      source: 'illustrative-fixture', ...view.lab, metrics: labMetrics(),
    }, null, 2), 'application/json'),
  };

  function startDemo() {
    document.addEventListener('click', event => {
      if (event.target.closest('.skip')) {
        event.preventDefault();
        main.focus();
      }
      const button = event.target.closest('[data-action]');
      if (button) actions[button.dataset.action]?.(button.dataset.value);
      if (event.target.closest('#menu-toggle')) toggleMenu(!document.body.classList.contains('menu-open'));
      if (event.target.closest('.rail a') || (dialog.open && event.target.closest('a[href^="#"]'))) {
        toggleMenu(false);
        if (dialog.open) dialog.close();
      }
    });

    document.addEventListener('input', event => {
      const container = event.target.closest('[data-filter-table]');
      if (container && event.target.name === 'query') filterRows(container);
      if (event.target.name === 'graph-query') graphContents();
    });

    document.addEventListener('change', event => {
      const target = event.target;
      const container = target.closest('[data-filter-table]');
      if (container && ['filter', 'filter-confidence'].includes(target.name)) filterRows(container);
      if (target.name === 'graph-filter') graphContents();
      if (target.name === 'revision') {
        view.target = target.value;
        render();
        document.querySelector('[name=revision]')?.focus();
      }
      const form = target.closest('#analysis-form');
      if (!form) return;
      form.querySelector('#analysis-error').hidden = true;
      if (['mode', 'workflow'].includes(target.name)) changeNewMode(form);
      if (target.name === 'project') {
        const p = state.projects.find(p => p.id === target.value);
        form.elements.release.replaceChildren(...p.releases.map(r => new Option(r, r)));
      }
      if (target.type === 'file') {
        target.closest('.drop').querySelector('[data-filename]').textContent = target.files[0]?.name ?? '';
      }
    });

    document.addEventListener('dragover', event => {
      const zone = event.target.closest('.drop');
      if (!zone) return;
      event.preventDefault();
      zone.classList.add('dragging');
    });

    document.addEventListener('dragleave', event => {
      const zone = event.target.closest('.drop');
      if (zone && !zone.contains(event.relatedTarget)) zone.classList.remove('dragging');
    });

    document.addEventListener('drop', event => {
      const zone = event.target.closest('.drop');
      if (!zone) return;
      event.preventDefault();
      zone.classList.remove('dragging');
      const file = event.dataTransfer?.files[0];
      if (!file) return;
      const files = new DataTransfer();
      files.items.add(file);
      const input = zone.querySelector('input');
      input.files = files.files;
      input.dispatchEvent(new Event('change', {bubbles: true}));
    });

    function submitDecision(form, verb, fields) {
      const a = analysis();
      const p = activeProposals(a).find(p => p.id === form.dataset.id);
      if (!p || !['accept','reject','edit','defer'].includes(verb)) return;
      const version = verb === 'edit' ? fields.get('version').trim() : verb === 'accept' ? p.version : null;
      if (['edit', 'accept'].includes(verb) && (!version || !/^[a-z0-9][a-z0-9._+-]*$/i.test(version))) {
        return formError(form, 'Nhập một phiên bản Maven cụ thể.');
      }
      applyDecision(a, p.id, {action: verb, version, note: fields.get('note').trim(), evidence: fields.get('evidence').trim()});
      persist();
      render();
      notify('Đã lưu quyết định ' + actionNames[verb] + '.');
    }

    function formError(form, message) {
      const error = form.querySelector('[data-error]');
      error.textContent = message;
      error.hidden = false;
    }

    document.addEventListener('submit', event => {
      const form = event.target;
      event.preventDefault();
      if (form.id === 'analysis-form') return saveAnalysis(form, false);
      const fields = new FormData(form);
      const kind = form.getAttribute('data-form');
      if (kind === 'decision') return submitDecision(form, event.submitter?.value, fields);
      if (kind === 'lab') {
        view.lab = Object.fromEntries(fields);
        return render();
      }
      if (kind === 'settings') {
        state.settings = Object.fromEntries(fields);
        persist();
        return notify('Đã lưu cài đặt.');
      }
      const name = fields.get('name')?.trim();
      if (!name) return formError(form, 'Nhập tên trước khi lưu.');
      if (kind === 'project') {
        if (state.projects.some(p => p.name.toLowerCase() === name.toLowerCase())) return formError(form, 'Tên project đã tồn tại.');
        const id = uuid();
        state.projects.push({id, name, releases: []});
        state.projectId = id;
        state.analysisId = null;
        view.newRelease = null;
      } else if (kind === 'release') {
        const p = state.projects.find(p => p.id === form.dataset.id);
        if (p.releases.includes(name)) return formError(form, 'Release đã tồn tại.');
        p.releases.unshift(name);
      }
      persist();
      render();
      notify('Đã lưu ' + (kind === 'project' ? 'project.' : 'release.'));
    });

    dialog.addEventListener('close', () => {
      if (dialogTrigger?.isConnected) dialogTrigger.focus();
      else if (!dialog.open) main.focus({preventScroll: true});
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && document.body.classList.contains('menu-open')) {
        toggleMenu(false);
        document.querySelector('#menu-toggle').focus();
      }
    });
    window.addEventListener('hashchange', () => render(true));
    render();
  }

  if (location.protocol === 'file:') startDemo();
  else window.StudioLive.connect({routes, routeNames, modes, engineNames, severityColors, escape, pill, btn, link, pageHead, card, table, metric, select, search, rowDetail, showDialog, toggleMenu, notify, formatTime}).then(connected => { if (!connected) startDemo(); });
})();
