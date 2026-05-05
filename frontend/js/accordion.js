// ── Star renderer ─────────────────────────────────────────────────
function renderStars(n, max = 5) {
  let html = '';
  for (let i = 1; i <= max; i++)
    html += `<span class="star ${i <= n ? 'on' : 'off'}">★</span>`;
  return html;
}

// ── Level badge ───────────────────────────────────────────────────
function levelBadge(level) {
  return `<span class="level-badge ${level}">${level}</span>`;
}

// ── Build accordion: threats → controls ───────────────────────────
function buildThreatAccordion(results) {
  const container = document.getElementById('multi-threat-accordion');
  container.innerHTML = '';
  if (!results || !results.length) {
    container.innerHTML = '<div style="color:var(--text-dim);padding:8px;font-size:11px">No results. Select threats and click ANALYSE.</div>';
    return;
  }
  results.forEach((item, idx) => {
    const t = item.threat;
    const div = document.createElement('div');
    div.className = 'acc-item';
    div.innerHTML = `
      <div class="acc-header" onclick="toggleAcc(this)">
        <div class="acc-left">
          <span class="acc-rank">T${idx+1}</span>
          <span class="acc-name">${t.name}</span>
        </div>
        <div class="acc-badges">
          ${renderStars(item.probability_1_5)} <span class="star-num">(${item.probability_1_5}/5)</span>
          ${levelBadge(item.risk_level)}
          <span style="font-size:10px;color:var(--text-dim)">${item.risk_weight}</span>
        </div>
      </div>
      <div class="acc-body">
        <div style="margin-bottom:6px">
          <span class="field-label">IMPACT: </span>
          <span class="impact-sentence">${t.impact}</span>
          <span style="margin-left:8px">${renderStars(t.impact_rating)}<span class="star-num">(${t.impact_rating}/5)</span></span>
        </div>
        <div class="section-label">TOP 5 CONTROLS (PRIORITY ORDER)</div>
        ${item.top_controls.map(c => `
          <div class="acc-sub-item">
            <div class="acc-sub-row">
              <span class="acc-sub-rank">P${c.rank}</span>
              <span class="acc-sub-name">${c.name}</span>
              <span>${renderStars(c.effectiveness_1_5)}<span class="star-num">(${c.effectiveness_1_5}/5)</span></span>
              <span class="rank-pct">${c.effectiveness}%</span>
            </div>
            <div class="rank-bar"><div class="rank-fill-green" style="width:${c.effectiveness}%"></div></div>
          </div>`).join('')}
        <div style="margin-top:6px">
          <span class="field-label">RESIDUAL RISK AFTER CONTROLS: </span>
          <span style="color:${item.residual_risk_pct > 50 ? 'var(--red)' : item.residual_risk_pct > 25 ? 'var(--amber)' : 'var(--green)'};font-family:var(--font-head)">${item.residual_risk_pct}%</span>
        </div>
      </div>`;
    container.appendChild(div);
  });
}

// ── Build accordion: controls → threats ───────────────────────────
function buildControlAccordion(results) {
  const container = document.getElementById('multi-control-accordion');
  container.innerHTML = '';
  if (!results || !results.length) {
    container.innerHTML = '<div style="color:var(--text-dim);padding:8px;font-size:11px">No results. Select controls and click ANALYSE.</div>';
    return;
  }
  results.forEach((item, idx) => {
    const c = item.control;
    const div = document.createElement('div');
    div.className = 'acc-item';
    div.innerHTML = `
      <div class="acc-header" onclick="toggleAcc(this)">
        <div class="acc-left">
          <span class="acc-rank">C${idx+1}</span>
          <span class="acc-name">${c.name}</span>
        </div>
        <div class="acc-badges">
          ${renderStars(c.effectiveness_1_5)}
          <span class="star-num">(${c.effectiveness_1_5}/5)</span>
          <span style="color:var(--accent);font-family:var(--font-head);font-size:11px">${c.effectiveness}%</span>
        </div>
      </div>
      <div class="acc-body">
        <div class="section-label" style="margin-bottom:6px">TOP 5 THREATS THIS CONTROL COVERS</div>
        ${item.top_threats.map(t => `
          <div class="acc-sub-item">
            <div class="acc-sub-row">
              <span class="acc-sub-rank">P${t.rank}</span>
              <span class="acc-sub-name">${t.name}</span>
              ${levelBadge(t.risk_level)}
              <span>${renderStars(t.probability_1_5)}<span class="star-num">(${t.probability_1_5}/5)</span></span>
            </div>
            <div class="acc-impact-text">
              Impact: ${t.impact} ${renderStars(t.impact_rating)}<span class="star-num">(${t.impact_rating}/5)</span>
            </div>
            <div class="rank-bar" style="margin-top:3px">
              <div class="rank-fill-red" style="width:${t.contribution_pct}%"></div>
            </div>
          </div>`).join('')}
      </div>`;
    container.appendChild(div);
  });
}

// ── Toggle accordion item ─────────────────────────────────────────
function toggleAcc(header) {
  const body = header.nextElementSibling;
  body.classList.toggle('open');
}