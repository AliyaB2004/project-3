import React, { useState, useCallback } from 'react'
import ReactSelect from 'react-select'
import {
  BarChart, Bar as RBar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell
} from 'recharts'
import { riskOrg } from '../api/api'
import { Bar, SectionTitle, Spinner, riskColor, effColor, ScoreBadge, RiskBadge } from './Shared'

export default function OrgRisk({ threats, controls }) {
  const [selT, setSelT] = useState([])
  const [selC, setSelC] = useState([])
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)

  const tOpts = threats.map(t => ({
    value: t.id,
    label: `[${t.id}] ${t.name}`,
    meta: t
  }))
  const cOpts = controls.map(c => ({
    value: c.id,
    label: `[${c.id}] ${c.name}`,
    meta: c
  }))

  const analyse = useCallback(async () => {
    if (!selT.length) return
    setLoading(true)
    try {
      const r = await riskOrg({
        threat_ids: selT.map(s => s.value),
        control_ids: selC.map(s => s.value),
      })
      setResult(r.data)
    } catch (e) { console.error(e) }
    finally { setLoading(false) }
  }, [selT, selC])

  /* Quick-add by category */
  const addCategory = (cat) => {
    const toAdd = threats
      .filter(t => t.category === cat)
      .map(t => ({ value: t.id, label: `[${t.id}] ${t.name}` }))
    const existing = new Set(selT.map(s => s.value))
    setSelT([...selT, ...toAdd.filter(o => !existing.has(o.value))])
    setResult(null)
  }

  const threatCats = [...new Set(threats.map(t => t.category))].sort()

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div style={{ flex: 1, minWidth: 260 }}>
            <div className="label">Organisation threats <span style={{ color: 'var(--text3)' }}>({selT.length} selected)</span></div>
            <ReactSelect classNamePrefix="select" options={tOpts} value={selT}
              onChange={v => { setSelT(v || []); setResult(null) }}
              isMulti placeholder="Select threats your org faces..." isSearchable />
          </div>
          <div style={{ flex: 1, minWidth: 260 }}>
            <div className="label">Controls deployed <span style={{ color: 'var(--text3)' }}>({selC.length} deployed)</span></div>
            <ReactSelect classNamePrefix="select" options={cOpts} value={selC}
              onChange={v => { setSelC(v || []); setResult(null) }}
              isMulti placeholder="Select controls currently deployed..." isSearchable />
          </div>
          <button className="btn-primary" disabled={loading || !selT.length} onClick={analyse} style={{ minWidth: 120 }}>
            {loading ? 'Calculating…' : 'Calculate Risk'}
          </button>
        </div>

        {/* Quick-add by category */}
        <div style={{ marginTop: 12 }}>
          <div className="label" style={{ marginBottom: 6 }}>Quick-add threats by category:</div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {threatCats.map(cat => (
              <button key={cat} onClick={() => addCategory(cat)}
                style={{
                  padding: '4px 10px', borderRadius: 20, border: '1px solid var(--border)',
                  background: 'var(--bg3)', color: 'var(--text2)', cursor: 'pointer', fontSize: 11,
                  transition: 'all .15s'
                }}
                onMouseEnter={e => e.target.style.borderColor = 'var(--accent)'}
                onMouseLeave={e => e.target.style.borderColor = 'var(--border)'}>
                + {cat}
              </button>
            ))}
            <button onClick={() => { setSelT(tOpts); setResult(null) }}
              style={{ padding: '4px 10px', borderRadius: 20, border: '1px solid var(--accent)', background: 'rgba(59,130,246,.1)', color: 'var(--accent)', cursor: 'pointer', fontSize: 11 }}>
              + All threats
            </button>
            <button onClick={() => { setSelT([]); setResult(null) }}
              style={{ padding: '4px 10px', borderRadius: 20, border: '1px solid var(--border)', background: 'var(--bg3)', color: 'var(--text3)', cursor: 'pointer', fontSize: 11 }}>
              Clear
            </button>
          </div>
        </div>
      </div>

      {loading && <Spinner />}

      {!loading && !result && (
        <div className="empty-state">
          <div className="icon">🏢</div>
          Select your organisation's active threats and deployed controls to calculate aggregate risk posture
        </div>
      )}

      {!loading && result && <OrgResult data={result} />}
    </div>
  )
}

function OrgResult({ data }) {
  const score = data.org_risk_score
  const rl = data.org_risk_level
  const borderCol = riskColor(rl?.label)

  /* Chart data — sorted by residual risk descending */
  const chartData = [...data.breakdown]
    .sort((a, b) => b.residual_risk - a.residual_risk)
    .slice(0, 15)
    .map(row => ({
      name: row.name.length > 18 ? row.name.slice(0, 18) + '…' : row.name,
      residual: row.residual_risk,
      severity: row.severity,
      color: riskColor(row.residual_risk_level?.label),
    }))

  /* Donut-like coverage stats */
  const levelCounts = data.breakdown.reduce((acc, row) => {
    const lbl = row.residual_risk_level?.label === 'Minimal'
      ? 'Low'
      : row.residual_risk_level?.label || 'Low'
    acc[lbl] = (acc[lbl] || 0) + 1
    return acc
  }, {})

  return (
    <div>
      {/* Hero score */}
      <div className="card" style={{ marginBottom: 16, border: `1px solid ${borderCol}44` }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
          <div>
            <div style={{ fontSize: 11, color: 'var(--text3)', textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 6 }}>
              Organisational aggregate risk score
            </div>
            <div style={{ fontSize: 52, fontWeight: 800, lineHeight: 1, color: borderCol }}>
              {score.toFixed(2)}
              <span style={{ fontSize: 18, color: 'var(--text3)', fontWeight: 400 }}>/10</span>
            </div>
          </div>
          <div style={{ textAlign: 'right' }}>
            <div style={{ background: borderCol + '22', color: borderCol, padding: '10px 28px', borderRadius: 10, fontSize: 28, fontWeight: 700, marginBottom: 8 }}>
              {rl?.label}
            </div>
            <div style={{ fontSize: 12, color: 'var(--text3)' }}>
              {data.total_threats} threats · {data.total_controls} controls deployed
            </div>
          </div>
        </div>

        <div style={{ margin: '16px 0 8px' }}>
          <Bar value={score} color={borderCol} height={10} />
        </div>

        <div className="g4" style={{ marginTop: 16 }}>
          <div className="metric">
            <div className="metric-label">Inherent risk</div>
            <div className="metric-val" style={{ color: riskColor(data.org_risk_level?.label) }}>{data.org_inherent_risk}/10</div>
          </div>
          <div className="metric">
            <div className="metric-label">Residual risk</div>
            <div className="metric-val" style={{ color: borderCol }}>{data.org_residual_risk}/10</div>
          </div>
          <div className="metric">
            <div className="metric-label">Risk reduction</div>
            <div className="metric-val" style={{ color: '#16a34a' }}>{data.overall_risk_reduction_pct}%</div>
          </div>
          <div className="metric">
            <div className="metric-label">Avg effectiveness</div>
            <div className="metric-val" style={{ color: effColor(data.avg_control_effectiveness) }}>{data.avg_control_effectiveness}/10</div>
          </div>
          <div className="metric">
            <div className="metric-label">Coverage</div>
            <div className="metric-val" style={{ color: riskColor(data.coverage_level?.label) }}>{data.coverage_pct}%</div>
            <div style={{ marginTop: 6, display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
              <RiskBadge level={data.coverage_level} />
              <span style={{ fontSize: 11, color: 'var(--text3)' }}>exposure</span>
            </div>
          </div>
          <div className="metric">
            <div className="metric-label">Gap</div>
            <div className="metric-val" style={{ color: riskColor(data.gap_level?.label) }}>{data.gap_pct}%</div>
            <div style={{ marginTop: 6 }}><RiskBadge level={data.gap_level} /></div>
          </div>
          <div className="metric">
            <div className="metric-label">Threats covered</div>
            <div className="metric-val" style={{ color: '#16a34a' }}>{data.covered_count}</div>
          </div>
          <div className="metric">
            <div className="metric-label">Risk trend</div>
            <div className="metric-val" style={{ color: data.risk_trend === 'Improving' ? '#16a34a' : data.risk_trend === 'Worsening' ? '#dc2626' : '#ca8a04', fontSize: 18 }}>{data.risk_trend}</div>
          </div>
        </div>

        {/* Residual level distribution */}
        <div style={{ marginTop: 14, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {['Critical', 'High', 'Medium', 'Low'].map(lbl => (
            <div key={lbl} style={{
              flex: 1, minWidth: 80, background: riskColor(lbl) + '15',
              border: `1px solid ${riskColor(lbl)}33`,
              borderRadius: 8, padding: '8px 12px', textAlign: 'center'
            }}>
              <div style={{ fontSize: 20, fontWeight: 700, color: riskColor(lbl) }}>{levelCounts[lbl] || 0}</div>
              <div style={{ fontSize: 10, color: riskColor(lbl) }}>{lbl}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Bar chart */}
      {chartData.length > 0 && (
        <div className="card" style={{ marginBottom: 16 }}>
          <SectionTitle>Residual risk per threat (top {chartData.length})</SectionTitle>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={chartData} layout="vertical" margin={{ left: 10, right: 20 }}>
              <XAxis type="number" domain={[0, 10]} tick={{ fill: 'var(--text3)', fontSize: 10 }} />
              <YAxis type="category" dataKey="name" width={150} tick={{ fill: 'var(--text2)', fontSize: 10 }} />
              <Tooltip
                contentStyle={{ background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 }}
                formatter={(v) => [v.toFixed(2), 'Residual Risk']}
              />
              <RBar dataKey="residual" radius={[0, 4, 4, 0]}>
                {chartData.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </RBar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Breakdown table */}
      <div className="card">
        <SectionTitle>Per-threat breakdown — sorted by residual risk</SectionTitle>
        {data.breakdown.map((row, i) => {
          const rc = riskColor(row.residual_risk_level?.label)
          const sc = riskColor(row.severity_level?.label)
          const ec = effColor(row.best_control_effectiveness)
          return (
            <div key={row.threat_id} style={{
              background: 'var(--bg3)', borderRadius: 8, padding: '12px 14px',
              marginBottom: 8, border: '1px solid var(--border)',
              borderLeft: `3px solid ${rc}`
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 8 }}>
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 2 }}>{row.name}</div>
                  <div style={{ fontSize: 11, color: 'var(--text3)' }}>
                    {row.category}
                    {row.best_control
                      ? <> · Best control: <strong style={{ color: 'var(--text2)' }}>{row.best_control}</strong> ({row.best_control_effectiveness}/10)</>
                      : <span style={{ color: '#dc2626' }}> · No effective control deployed</span>
                    }
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexShrink: 0 }}>
                  <span style={{ fontSize: 11, color: sc }}>{row.severity}/10</span>
                  <span style={{ color: 'var(--text3)' }}>→</span>
                  <ScoreBadge score={row.residual_risk} />
                </div>
              </div>
              <Bar value={row.residual_risk} color={rc} height={5} />
              <div style={{ display: 'flex', gap: 16, marginTop: 6, fontSize: 11 }}>
                <span style={{ color: '#16a34a' }}>↓ {row.risk_reduction_pct}% reduced</span>
                <span style={{ color: riskColor(row.coverage_level?.label) }}>Coverage: <strong>{row.coverage_score}%</strong> ({row.coverage_condition})</span>
                <span style={{ color: riskColor(row.gap_level?.label) }}>Gap: <strong>{row.gap_score}%</strong> ({row.gap_condition})</span>
                <span style={{ color: 'var(--text3)' }}>Probability: <strong style={{ color: row.probability > 60 ? '#dc2626' : row.probability > 35 ? '#ca8a04' : '#16a34a' }}>{row.probability}%</strong></span>
              </div>
            </div>
          )
        })}
      </div>

      {/* Gap threats */}
      {data.gap_threats?.length > 0 && (
        <div className="card" style={{ marginTop: 12, borderColor: '#dc262644' }}>
          <SectionTitle>⚠ Threat gaps — no effective control deployed</SectionTitle>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
            {data.gap_threats.map(name => (
              <span key={name} style={{
                background: '#450a0a', color: '#dc2626', border: '1px solid #dc262633',
                borderRadius: 6, padding: '4px 10px', fontSize: 11
              }}>{name}</span>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
