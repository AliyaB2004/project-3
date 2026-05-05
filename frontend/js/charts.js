Chart.defaults.color = '#3a7a72';
Chart.defaults.borderColor = '#0d3a35';
Chart.defaults.font.family = "'Share Tech Mono', monospace";
Chart.defaults.font.size = 10;

let safetyDonut = null, threatBar = null, controlRadar = null,
    trendChart = null, clusterChart = null;

// ── Safety donut ──────────────────────────────────────────────────
function drawSafetyDonut(pct) {
  const ctx = document.getElementById('safety-donut').getContext('2d');
  if (safetyDonut) safetyDonut.destroy();
  safetyDonut = new Chart(ctx, {
    type: 'doughnut',
    data: {
      datasets: [{
        data: [pct, 100 - pct],
        backgroundColor: ['#00e5c0', '#0d3a35'],
        borderWidth: 0,
      }]
    },
    options: {
      responsive: false, cutout: '75%',
      animation: { duration: 800 },
      plugins: { legend: { display: false }, tooltip: { enabled: false } }
    }
  });
}

// ── Semi-circle gauge ─────────────────────────────────────────────
function drawGauge(canvasId, pct) {
  const canvas = document.getElementById(canvasId);
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);
  const cx = w / 2, cy = h * 0.88, r = Math.min(w * 0.42, h * 0.8);
  ctx.beginPath();
  ctx.arc(cx, cy, r, Math.PI, 2 * Math.PI);
  ctx.strokeStyle = '#0d3a35'; ctx.lineWidth = 9; ctx.stroke();
  const angle = Math.PI + (pct / 100) * Math.PI;
  const color = pct > 60 ? '#ff3b3b' : pct > 30 ? '#f5a623' : '#00e5c0';
  ctx.beginPath();
  ctx.arc(cx, cy, r, Math.PI, angle);
  ctx.strokeStyle = color; ctx.lineWidth = 9; ctx.lineCap = 'round'; ctx.stroke();
  ctx.fillStyle = color;
  ctx.font = `bold 15px Orbitron, monospace`;
  ctx.textAlign = 'center';
  ctx.fillText(`${Math.round(pct)}%`, cx, cy - 5);
}

// ── Threat bar chart ──────────────────────────────────────────────
function drawThreatBar(controls) {
  const ctx = document.getElementById('t-bar-chart').getContext('2d');
  if (threatBar) threatBar.destroy();
  threatBar = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: controls.map(c => c.name),
      datasets: [{
        data: controls.map(c => c.effectiveness),
        backgroundColor: 'rgba(0,229,192,0.55)',
        borderColor: '#00e5c0', borderWidth: 1, borderRadius: 2
      }]
    },
    options: {
      responsive: true,
      plugins: { legend: { display: false }, tooltip: { callbacks: { label: c => `${c.raw}%` } } },
      scales: {
        y: { min: 50, max: 100, ticks: { color: '#3a7a72' }, grid: { color: '#0d3a35' } },
        x: { ticks: { color: '#3a7a72', maxRotation: 35, font: { size: 9 } }, grid: { display: false } }
      }
    }
  });
}

// ── Control radar ─────────────────────────────────────────────────
function drawControlRadar(threats) {
  const ctx = document.getElementById('c-radar').getContext('2d');
  if (controlRadar) controlRadar.destroy();
  controlRadar = new Chart(ctx, {
    type: 'radar',
    data: {
      labels: threats.map(t => t.name.substring(0, 12)),
      datasets: [{
        data: threats.map(t => t.contribution_pct),
        backgroundColor: 'rgba(0,229,192,0.12)',
        borderColor: '#00e5c0', borderWidth: 1.5,
        pointBackgroundColor: '#00e5c0', pointRadius: 3
      }]
    },
    options: {
      responsive: false,
      plugins: { legend: { display: false } },
      scales: {
        r: {
          angleLines: { color: '#0d3a35' },
          grid: { color: '#0d3a35' },
          pointLabels: { color: '#3a7a72', font: { size: 9 } },
          ticks: { display: false }, min: 0
        }
      }
    }
  });
}

// ── Trend chart (ML) ──────────────────────────────────────────────
function drawTrend(data) {
  const ctx = document.getElementById('trend-chart').getContext('2d');
  if (trendChart) trendChart.destroy();
  trendChart = new Chart(ctx, {
    type: 'line',
    data: {
      labels: data.map(d => d.month),
      datasets: [
        {
          label: 'Overall Risk', data: data.map(d => d.raw_risk),
          borderColor: '#ff3b3b', backgroundColor: 'rgba(255,59,59,0.07)',
          borderWidth: 2, tension: 0.4, fill: true, pointRadius: 3, pointBackgroundColor: '#ff3b3b'
        },
        {
          label: 'Controlled Risk', data: data.map(d => d.controlled_risk),
          borderColor: '#00e5a0', backgroundColor: 'rgba(0,229,160,0.07)',
          borderWidth: 2, tension: 0.4, fill: true, pointRadius: 3, pointBackgroundColor: '#00e5a0'
        }
      ]
    },
    options: {
      responsive: true,
      interaction: { mode: 'index', intersect: false },
      plugins: { legend: { display: false } },
      scales: {
        y: { ticks: { color: '#3a7a72' }, grid: { color: '#0d3a35' } },
        x: { ticks: { color: '#3a7a72' }, grid: { color: '#0d3a35' } }
      }
    }
  });
}

// ── Cluster chart (ML) ────────────────────────────────────────────
function drawClusters(data) {
  const ctx = document.getElementById('cluster-chart').getContext('2d');
  if (clusterChart) clusterChart.destroy();
  const colors = {
    'Critical Zone': '#ff3b3b', 'High Risk': '#f5a623',
    'Medium Risk': '#00e5c0',   'Low Risk':  '#3a7a72'
  };
  const groups = {};
  data.forEach(d => {
    const k = d.cluster_name;
    if (!groups[k]) groups[k] = [];
    groups[k].push({ x: d.severity, y: d.likelihood, r: Math.max(3, d.residual / 5) });
  });
  const datasets = Object.entries(groups).map(([name, points]) => ({
    label: name, data: points,
    backgroundColor: (colors[name] || '#888') + '88',
    borderColor: colors[name] || '#888', borderWidth: 1
  }));
  clusterChart = new Chart(ctx, {
    type: 'bubble', data: { datasets },
    options: {
      responsive: true,
      plugins: { legend: { labels: { color: '#3a7a72', boxWidth: 8, font: { size: 9 } } } },
      scales: {
        x: { min: 0, max: 11, title: { display: true, text: 'Severity', color: '#3a7a72', font: { size: 9 } }, ticks: { color: '#3a7a72' }, grid: { color: '#0d3a35' } },
        y: { min: 0, max: 11, title: { display: true, text: 'Likelihood', color: '#3a7a72', font: { size: 9 } }, ticks: { color: '#3a7a72' }, grid: { color: '#0d3a35' } }
      }
    }
  });
}