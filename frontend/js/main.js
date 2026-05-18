let allThreats = [], allControls = [];

// ── INIT ──────────────────────────────────────────────────────────
async function init() {
  try {
    [allThreats, allControls] = await Promise.all([
      apiFetch('/threats'), apiFetch('/controls')
    ]);
    populateDropdowns();
    buildCheckboxList('mt-checkbox-list', allThreats,  'threat',  'mt-sel-count');
    buildCheckboxList('mc-checkbox-list', allControls, 'control', 'mc-sel-count');
    await loadSafety();
    await loadMLTrend();
    await loadMLClusters();

    const tSel = document.getElementById('t-select');
    const cSel = document.getElementById('c-select');
    if (tSel.options.length) { tSel.selectedIndex = 0; await loadThreatAnalysis(tSel.value); }
    if (cSel.options.length) { cSel.selectedIndex = 0; await loadControlAnalysis(cSel.value); }
  } catch(e) {
    console.error('Init failed — is backend running on port 8000?', e);
  }
}

// ── DROPDOWNS ─────────────────────────────────────────────────────
function populateDropdowns() {
  const tSel = document.getElementById('t-select');
  const cSel = document.getElementById('c-select');
  allThreats.forEach(t  => tSel.add(new Option(`${t.id} – ${t.name}`, t.id)));
  allControls.forEach(c => cSel.add(new Option(`${c.id} – ${c.name}`, c.id)));
  document.getElementById('threat-count').textContent  = allThreats.length;
  document.getElementById('control-count').textContent = allControls.length;

  document.getElementById('t-search').addEventListener('input', e => {
    filterSelect('t-select', e.target.value, allThreats,  x => `${x.id} – ${x.name}`);
  });
  document.getElementById('c-search').addEventListener('input', e => {
    filterSelect('c-select', e.target.value, allControls, x => `${x.id} – ${x.name}`);
  });
  tSel.addEventListener('dblclick', () => analyseCurrentThreat());
  cSel.addEventListener('dblclick', () => analyseCurrentControl());
}

function filterSelect(selId, query, items, labelFn) {
  const sel = document.getElementById(selId);
  const q   = query.toLowerCase().trim();
  sel.innerHTML = '';
  const filtered = q ? items.filter(x => labelFn(x).toLowerCase().includes(q)) : items;
  filtered.forEach(x => sel.add(new Option(labelFn(x), x.id)));
  if (sel.options.length) sel.selectedIndex = 0;
}

// ── ANALYSE BUTTONS ───────────────────────────────────────────────
async function analyseCurrentThreat() {
  const sel = document.getElementById('t-select');
  if (!sel.value) { alert('Please select a threat from the list first'); return; }
  await loadThreatAnalysis(sel.value);
}

async function analyseCurrentControl() {
  const sel = document.getElementById('c-select');
  if (!sel.value) { alert('Please select a control from the list first'); return; }
  await loadControlAnalysis(sel.value);
}

// ── SAFETY ────────────────────────────────────────────────────────
async function loadSafety() {
  const d = await apiFetch('/analysis/safety');
  document.getElementById('safety-pct').textContent = d.safety_probability.toFixed(1);
  drawSafetyDonut(d.safety_probability);
}

// ── THREAT ANALYSIS ───────────────────────────────────────────────
async function loadThreatAnalysis(id) {
  if (!id) return;
  const d = await apiFetch(`/analysis/threat/${id}`);
  const t = d.threat;
  document.getElementById('t-meta').style.display    = 'flex';
  document.getElementById('t-weight').textContent     = d.risk_weight;
  const lBadge = document.getElementById('t-level');
  lBadge.textContent = d.risk_level;
  lBadge.className   = `level-badge ${d.risk_level}`;
  document.getElementById('t-prob-stars').innerHTML   = renderStars(d.probability_1_5);
  document.getElementById('t-prob-num').textContent   = `(${d.probability_1_5}/5)`;
  document.getElementById('t-impact-stars').innerHTML = renderStars(t.impact_rating);
  document.getElementById('t-impact-num').textContent = `(${t.impact_rating}/5)`;
  document.getElementById('t-impact-text').textContent = t.impact;
  const list = document.getElementById('t-controls-list');
  list.innerHTML = '';
  d.top_controls.forEach(c => {
    const el = document.createElement('div');
    el.className = 'rank-item';
    el.innerHTML = `
      <div class="rank-row">
        <span class="rank-num">P${c.rank}</span>
        <span class="rank-name">${c.name}</span>
        <span>${renderStars(c.effectiveness_1_5)}</span>
        <span class="rank-pct">${c.effectiveness}%</span>
      </div>
      <div class="rank-bar"><div class="rank-fill-green" style="width:${c.effectiveness}%"></div></div>`;
    list.appendChild(el);
  });
  drawThreatBar(d.top_controls);
  drawGauge('t-gauge', d.residual_risk_pct);
}

// ── CONTROL ANALYSIS ──────────────────────────────────────────────
async function loadControlAnalysis(id) {
  if (!id) return;
  const d = await apiFetch(`/analysis/control/${id}`);
  const c = d.control;
  document.getElementById('c-meta').style.display = 'flex';
  document.getElementById('c-eff').textContent     = c.effectiveness;
  document.getElementById('c-eff-stars').innerHTML = renderStars(c.effectiveness_1_5);
  document.getElementById('c-eff-num').textContent = `(${c.effectiveness_1_5}/5)`;
  const list = document.getElementById('c-threats-list');
  list.innerHTML = '';
  d.top_threats.forEach(t => {
    const el = document.createElement('div');
    el.className = 'rank-item';
    el.innerHTML = `
      <div class="rank-row">
        <span class="rank-num">P${t.rank}</span>
        <span class="rank-name">${t.name}</span>
        <span class="level-badge ${t.risk_level}">${t.risk_level}</span>
        <span>${renderStars(t.probability_1_5)}</span>
      </div>
      <div class="rank-bar"><div class="rank-fill-red" style="width:${t.contribution_pct}%"></div></div>`;
    list.appendChild(el);
  });
  drawControlRadar(d.top_threats);
}

// ── UNKNOWN THREAT PREDICT ────────────────────────────────────────
async function predictUnknownThreat() {
  const name = document.getElementById('unk-threat-input').value.trim();
  if (!name) { alert('Please type a threat name first'); return; }

  const resultBox = document.getElementById('unk-threat-result');
  resultBox.style.display = 'block';
  resultBox.innerHTML = '<div class="unk-loading">Analysing with Ensemble ML...</div>';

  try {
    const d = await apiPost('/ml/unknown-threat', { name });
    resultBox.innerHTML = `
      <div class="unk-header">
        <span class="unk-title">🔍 "${d.input_name}"</span>
        <span class="level-badge ${riskLevelFromScore(d.ml_risk_level)}">${riskLevelFromScore(d.ml_risk_level)}</span>
      </div>
      <div class="unk-meta-row">
        <span class="meta-key">INFERRED CATEGORY</span><span class="unk-val">${d.inferred_category}</span>
        <span class="meta-key">SEVERITY</span><span class="unk-val">${d.inferred_severity}/10</span>
        <span class="meta-key">LIKELIHOOD</span><span class="unk-val">${d.inferred_likelihood}/10</span>
      </div>
      <div class="unk-meta-row">
        <span class="meta-key">ML RISK LEVEL</span>
        <span>${renderStars(d.probability_1_5)}</span>
        <span class="star-num">(${d.probability_1_5}/5)</span>
        <span class="meta-key" style="margin-left:8px">CONFIDENCE</span>
        <span class="unk-val">${d.ml_confidence_pct}%</span>
      </div>
      <div class="unk-meta-row">
        <span class="meta-key">MODEL USED</span>
        <span class="unk-model">${d.model_used}</span>
      </div>
      <div class="section-label" style="margin-top:8px">TOP 5 SUGGESTED CONTROLS (ML PREDICTED)</div>
      ${d.suggested_controls.map(c => `
        <div class="rank-item" style="margin-top:4px">
          <div class="rank-row">
            <span class="rank-num">P${c.rank}</span>
            <span class="rank-name">${c.name}</span>
            <span class="chk-cat">${c.category}</span>
            <span>${renderStars(c.effectiveness_1_5)}</span>
            <span class="rank-pct">${c.effectiveness}%</span>
          </div>
          <div class="rank-bar"><div class="rank-fill-green" style="width:${c.effectiveness}%"></div></div>
        </div>`).join('')}`;
  } catch(e) {
    resultBox.innerHTML = `<div style="color:var(--red)">Error: ${e.message}</div>`;
  }
}

// ── UNKNOWN CONTROL PREDICT ───────────────────────────────────────
async function predictUnknownControl() {
  const name = document.getElementById('unk-control-input').value.trim();
  if (!name) { alert('Please type a control name first'); return; }

  const resultBox = document.getElementById('unk-control-result');
  resultBox.style.display = 'block';
  resultBox.innerHTML = '<div class="unk-loading">Analysing with ML...</div>';

  try {
    const d = await apiPost('/ml/unknown-control', { name });
    resultBox.innerHTML = `
      <div class="unk-header">
        <span class="unk-title">🛡 "${d.input_name}"</span>
        <span class="unk-val">Effectiveness: ${renderStars(d.effectiveness_1_5)} (${d.effectiveness_1_5}/5)</span>
      </div>
      <div class="unk-meta-row">
        <span class="meta-key">INFERRED CATEGORY</span><span class="unk-val">${d.inferred_category}</span>
        <span class="meta-key" style="margin-left:8px">MODEL USED</span>
        <span class="unk-model">${d.model_used}</span>
      </div>
      <div class="section-label" style="margin-top:8px">TOP 5 THREATS THIS CONTROL LIKELY COVERS</div>
      ${d.suggested_threats.map(t => `
        <div class="rank-item" style="margin-top:4px">
          <div class="rank-row">
            <span class="rank-num">P${t.rank}</span>
            <span class="rank-name">${t.name}</span>
            <span class="level-badge ${t.risk_level}">${t.risk_level}</span>
            <span>${renderStars(t.probability_1_5)}</span>
          </div>
          <div class="acc-impact-text">${t.impact} ${renderStars(t.impact_rating)}<span class="star-num">(${t.impact_rating}/5)</span></div>
          <div class="rank-bar" style="margin-top:3px">
            <div class="rank-fill-red" style="width:${t.severity * 10}%"></div>
          </div>
        </div>`).join('')}`;
  } catch(e) {
    resultBox.innerHTML = `<div style="color:var(--red)">Error: ${e.message}</div>`;
  }
}

function riskLevelFromScore(score) {
  if (score >= 5) return 'CRITICAL';
  if (score >= 4) return 'HIGH';
  if (score >= 3) return 'MEDIUM';
  return 'LOW';
}

// ── CHECKBOX LIST ─────────────────────────────────────────────────
function buildCheckboxList(containerId, items, type, countId) {
  const container = document.getElementById(containerId);
  container.innerHTML = '';
  items.forEach(item => {
    const div = document.createElement('div');
    div.className    = 'chk-item';
    div.dataset.id   = item.id;
    div.dataset.name = item.name.toLowerCase();
    div.innerHTML = `
      <div class="chk-box"><span class="chk-tick">✓</span></div>
      <span class="chk-id">${item.id}</span>
      <span class="chk-name">${item.name}</span>
      <span class="chk-cat">${item.category}</span>`;
    div.addEventListener('click', () => toggleCheckbox(div, countId));
    container.appendChild(div);
  });
}

function toggleCheckbox(div, countId) {
  div.classList.toggle('checked');
  updateSelCount(div.closest('.checkbox-list'), countId);
}

function updateSelCount(container, countId) {
  const n = container.querySelectorAll('.chk-item.checked').length;
  document.getElementById(countId).textContent = `${n} selected`;
}

function filterCheckboxes(searchId, listId, countId) {
  const q     = document.getElementById(searchId).value.toLowerCase();
  const items = document.querySelectorAll(`#${listId} .chk-item`);
  items.forEach(item => {
    const match = item.dataset.name.includes(q) || item.dataset.id.toLowerCase().includes(q);
    item.style.display = match ? 'flex' : 'none';
  });
  updateSelCount(document.getElementById(listId), countId);
}

function selectAllCheckboxes(listId, countId) {
  document.querySelectorAll(`#${listId} .chk-item`).forEach(item => {
    if (item.style.display !== 'none') item.classList.add('checked');
  });
  updateSelCount(document.getElementById(listId), countId);
}

function clearAllCheckboxes(listId, countId) {
  document.querySelectorAll(`#${listId} .chk-item`).forEach(item => item.classList.remove('checked'));
  updateSelCount(document.getElementById(listId), countId);
}

function getCheckedIds(listId) {
  return Array.from(document.querySelectorAll(`#${listId} .chk-item.checked`))
              .map(el => el.dataset.id);
}

// ── MULTI ANALYSIS ────────────────────────────────────────────────
async function runMultiThreats() {
  const ids = getCheckedIds('mt-checkbox-list');
  if (!ids.length) { alert('Please tick at least one threat'); return; }
  const data = await apiPost('/analysis/multi/threats', { threat_ids: ids, control_ids: [] });
  buildThreatAccordion(data.results);
}

async function runMultiControls() {
  const ids = getCheckedIds('mc-checkbox-list');
  if (!ids.length) { alert('Please tick at least one control'); return; }
  const data = await apiPost('/analysis/multi/controls', { threat_ids: [], control_ids: ids });
  buildControlAccordion(data.results);
}

async function runCombined() {
  const ids = getCheckedIds('mt-checkbox-list');
  if (!ids.length) { alert('Please tick at least one threat first'); return; }
  const data = await apiPost('/analysis/combined', { threat_ids: ids, control_ids: [] });
  document.getElementById('combined-score-box').style.display = 'flex';
  document.getElementById('combined-risk').textContent   = data.company_risk_score.toFixed(1);
  document.getElementById('combined-safety').textContent = data.safety_probability.toFixed(1) + '%';
}

// ── TAB SWITCH ────────────────────────────────────────────────────
function switchTab(tab) {
  ['threats','controls','unknown'].forEach(t => {
    document.getElementById(`tab-content-${t}`).style.display = t === tab ? 'block' : 'none';
    document.getElementById(`tab-${t === 'threats' ? 'thr' : t === 'controls' ? 'ctrl' : 'unk'}`)
            .classList.toggle('active', t === tab);
  });
}

// ── ML CHARTS ─────────────────────────────────────────────────────
async function loadMLTrend() {
  try { drawTrend(await apiFetch('/ml/trend')); } catch(e) {}
}
async function loadMLClusters() {
  try { drawClusters(await apiFetch('/ml/clusters')); } catch(e) {}
}

document.addEventListener('DOMContentLoaded', init);