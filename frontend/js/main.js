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

    // auto-load first items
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

  // typing in search filters the dropdown list instantly
  document.getElementById('t-search').addEventListener('input', e => {
    filterSelect('t-select', e.target.value, allThreats,  x => `${x.id} – ${x.name}`);
  });
  document.getElementById('c-search').addEventListener('input', e => {
    filterSelect('c-select', e.target.value, allControls, x => `${x.id} – ${x.name}`);
  });

  // clicking a row in the dropdown highlights it — ANALYSE button triggers the load
  // also support double-click on dropdown item to analyse immediately
  tSel.addEventListener('dblclick', () => analyseCurrentThreat());
  cSel.addEventListener('dblclick', () => analyseCurrentControl());
}

// ── FILTER DROPDOWN ───────────────────────────────────────────────
function filterSelect(selId, query, items, labelFn) {
  const sel = document.getElementById(selId);
  const q   = query.toLowerCase().trim();
  sel.innerHTML = '';
  const filtered = q
    ? items.filter(x => labelFn(x).toLowerCase().includes(q))
    : items;
  filtered.forEach(x => sel.add(new Option(labelFn(x), x.id)));
  // auto-highlight first result so user can see it
  if (sel.options.length) sel.selectedIndex = 0;
}

// ── ANALYSE BUTTONS (Panel 1 & 2) ─────────────────────────────────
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

// ── SAFETY DONUT ──────────────────────────────────────────────────
async function loadSafety() {
  const d = await apiFetch('/analysis/safety');
  document.getElementById('safety-pct').textContent = d.safety_probability.toFixed(1);
  drawSafetyDonut(d.safety_probability);
}

// ── THREAT ANALYSIS (Panel 1) ─────────────────────────────────────
async function loadThreatAnalysis(id) {
  if (!id) return;
  const d = await apiFetch(`/analysis/threat/${id}`);
  const t = d.threat;

  document.getElementById('t-meta').style.display = 'flex';
  document.getElementById('t-weight').textContent = d.risk_weight;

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

// ── CONTROL ANALYSIS (Panel 2) ────────────────────────────────────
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

// ── CHECKBOX LIST BUILDER (Panel 3) ───────────────────────────────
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

// ── MULTI THREATS ACCORDION ───────────────────────────────────────
async function runMultiThreats() {
  const ids = getCheckedIds('mt-checkbox-list');
  if (!ids.length) { alert('Please tick at least one threat from the list'); return; }
  const data = await apiPost('/analysis/multi/threats', { threat_ids: ids, control_ids: [] });
  buildThreatAccordion(data.results);
}

// ── MULTI CONTROLS ACCORDION ──────────────────────────────────────
async function runMultiControls() {
  const ids = getCheckedIds('mc-checkbox-list');
  if (!ids.length) { alert('Please tick at least one control from the list'); return; }
  const data = await apiPost('/analysis/multi/controls', { threat_ids: [], control_ids: ids });
  buildControlAccordion(data.results);
}

// ── COMBINED RISK SCORE ───────────────────────────────────────────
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
  document.getElementById('tab-content-threats').style.display  = tab === 'threats'  ? 'block' : 'none';
  document.getElementById('tab-content-controls').style.display = tab === 'controls' ? 'block' : 'none';
  document.getElementById('tab-thr').classList.toggle('active',  tab === 'threats');
  document.getElementById('tab-ctrl').classList.toggle('active', tab === 'controls');
}

// ── ML TREND + CLUSTERS ───────────────────────────────────────────
async function loadMLTrend() {
  try { drawTrend(await apiFetch('/ml/trend')); }
  catch(e) { console.error('Trend error', e); }
}

async function loadMLClusters() {
  try { drawClusters(await apiFetch('/ml/clusters')); }
  catch(e) { console.error('Cluster error', e); }
}

// ── START ─────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', init);