import React, { useState, useCallback } from 'react'
import CreatableSelect from 'react-select/creatable'
import { RadarChart, PolarGrid, PolarAngleAxis, Radar, ResponsiveContainer, Tooltip } from 'recharts'
import { riskPair } from '../api/api'
import {
  RiskBadge, Bar, SectionTitle, Spinner, ImpactBox,
  riskColor, effColor, effLabel, ProbabilityRing, ScoreBadge, selectInputStyles
} from './Shared'

export default function PairRisk({ threats, controls }) {
  const [selT, setSelT] = useState(null)
  const [selC, setSelC] = useState(null)
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)

  const tOpts = threats.map(t => ({ value: t.id, label: `[${t.id}] ${t.name}`, meta: t }))
  const cOpts = controls.map(c => ({ value: c.id, label: `[${c.id}] ${c.name}`, meta: c }))

  const analyse = useCallback(async () => {
    if (!selT || !selC) return
    setLoading(true)
    try {
      const payload = {}
      const threatValue = selT.value?.toString().trim()
      const controlValue = selC.value?.toString().trim()
      if (!threatValue || !controlValue) return
      if (selT.meta) payload.threat_id = threatValue
      else payload.threat_name = threatValue
      if (selC.meta) payload.control_id = controlValue
      else payload.control_name = controlValue
      const r = await riskPair(payload)
      setResult(r.data)
    } catch (e) { console.error(e) }
    finally { setLoading(false) }
  }, [selT, selC])

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div style={{ flex: 1, minWidth: 240 }}>
            <div className="label">Select threat</div>
            <CreatableSelect classNamePrefix="select" options={tOpts}
              value={selT} onChange={v => { setSelT(v); setResult(null) }}
              placeholder="Search threat or type custom..." isSearchable isClearable
              styles={selectInputStyles}
              formatCreateLabel={input => `Use custom threat: "${input}"`} />
          </div>
          <div style={{ flex: 1, minWidth: 240 }}>
            <div className="label">Select control</div>
            <CreatableSelect classNamePrefix="select" options={cOpts}
              value={selC} onChange={v => { setSelC(v); setResult(null) }}
              placeholder="Search control or type custom..." isSearchable isClearable
              styles={selectInputStyles}
              formatCreateLabel={input => `Use custom control: "${input}"`} />
          </div>
          <button className="btn-primary" disabled={loading || !selT || !selC} onClick={analyse}>
            {loading ? 'Analysing…' : 'Analyse Pair'}
          </button>
        </div>
      </div>

      {loading && <Spinner />}

      {!loading && !result && (
        <div className="empty-state">
          <div className="icon">⚖️</div>
          Select a threat and a control to see the detailed pair risk analysis
        </div>
      )}

      {!loading && result && <PairResult data={result} />}
    </div>
  )
}

function PairResult({ data }) {
  const { threat, control, analysis } = data
  const ec = effColor(analysis.effectiveness)
  const rc = riskColor(analysis.residual_risk_level?.label)

  /* Radar chart data — CIA before vs after */
  const radarData = [
    { axis: 'Confidentiality', before: analysis.original_cia.confidentiality, after: analysis.residual_cia.confidentiality },
    { axis: 'Integrity',       before: analysis.original_cia.integrity,       after: analysis.residual_cia.integrity },
    { axis: 'Availability',    before: analysis.original_cia.availability,    after: analysis.residual_cia.availability },
  ]

  return (
    <div>
      {/* Top summary cards */}
      <div className="g4" style={{ marginBottom: 16 }}>
        <div className="metric" style={{ borderLeft: `3px solid ${riskColor(analysis.inherent_risk_level?.label)}` }}>
          <div className="metric-label">Inherent Risk</div>
          <div className="metric-val" style={{ color: riskColor(analysis.inherent_risk_level?.label) }}>
            {analysis.inherent_risk}<span style={{ fontSize: 13, color: 'var(--text3)' }}>/10</span>
          </div>
          <div style={{ marginTop: 6 }}><RiskBadge level={analysis.inherent_risk_level} /></div>
        </div>
        <div className="metric" style={{ borderLeft: `3px solid ${ec}` }}>
          <div className="metric-label">Control Effectiveness</div>
          <div className="metric-val" style={{ color: ec }}>
            {analysis.effectiveness}<span style={{ fontSize: 13, color: 'var(--text3)' }}>/10</span>
          </div>
          <div style={{ marginTop: 6, fontSize: 11, color: ec }}>{analysis.effectiveness_label}</div>
        </div>
        <div className="metric" style={{ borderLeft: `3px solid ${rc}` }}>
          <div className="metric-label">Residual Risk</div>
          <div className="metric-val" style={{ color: rc }}>
            {analysis.residual_risk}<span style={{ fontSize: 13, color: 'var(--text3)' }}>/10</span>
          </div>
          <div style={{ marginTop: 6 }}><RiskBadge level={analysis.residual_risk_level} /></div>
        </div>
        <div className="metric" style={{ borderLeft: '3px solid #16a34a', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
          <div className="metric-label">Attack Probability</div>
          <ProbabilityRing value={analysis.probability} />
        </div>
      </div>

      <div className="g2" style={{ marginBottom: 16 }}>
        {/* Left: risk reduction panel */}
        <div className="card">
          <SectionTitle>Risk Reduction Analysis</SectionTitle>

          <div style={{ marginBottom: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
              <span style={{ color: 'var(--text2)' }}>Inherent risk</span>
              <span style={{ color: riskColor(analysis.inherent_risk_level?.label) }}>{analysis.inherent_risk}/10</span>
            </div>
            <Bar value={analysis.inherent_risk} color={riskColor(analysis.inherent_risk_level?.label)} height={8} />
          </div>

          <div style={{ marginBottom: 16 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
              <span style={{ color: 'var(--text2)' }}>Residual risk</span>
              <span style={{ color: rc }}>{analysis.residual_risk}/10</span>
            </div>
            <Bar value={analysis.residual_risk} color={rc} height={8} />
          </div>

          {/* Reduction pill */}
          <div style={{ background: '#052e16', border: '1px solid #16a34a44', borderRadius: 8, padding: '10px 14px', fontSize: 13 }}>
            <span style={{ color: '#16a34a', fontWeight: 700 }}>↓ {analysis.risk_reduction_pct}%</span>
            <span style={{ color: 'var(--text2)', marginLeft: 8 }}>
              ({analysis.risk_reduction.toFixed(1)} pts) — {analysis.inherent_risk_level?.label} → {analysis.residual_risk_level?.label}
            </span>
          </div>

          <div className="divider" />

          {/* Formula */}
          <div style={{ fontSize: 11, color: 'var(--text3)', lineHeight: 1.9 }}>
            <div><strong>Formula:</strong> Residual = Inherent × (1 − Effectiveness / 10)</div>
            <div>{analysis.inherent_risk} × (1 − {analysis.effectiveness}/10) = <strong>{analysis.residual_risk}</strong></div>
            <div style={{ marginTop: 4 }}>ML score = 40% TF-IDF cosine sim + 60% category affinity</div>
          </div>
        </div>

        {/* Right: radar chart */}
        <div className="card">
          <SectionTitle>CIA Impact — Before vs After Control</SectionTitle>
          <ResponsiveContainer width="100%" height={200}>
            <RadarChart data={radarData}>
              <PolarGrid stroke="var(--border)" />
              <PolarAngleAxis dataKey="axis" tick={{ fill: 'var(--text2)', fontSize: 11 }} />
              <Radar name="Before" dataKey="before" stroke="#dc2626" fill="#dc2626" fillOpacity={0.25} />
              <Radar name="After"  dataKey="after"  stroke="#16a34a" fill="#16a34a" fillOpacity={0.2} />
              <Tooltip contentStyle={{ background: 'var(--bg2)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 }} />
            </RadarChart>
          </ResponsiveContainer>
          <div style={{ display: 'flex', gap: 16, justifyContent: 'center', marginTop: 8 }}>
            <span style={{ fontSize: 11, color: '#dc2626' }}>● Before control</span>
            <span style={{ fontSize: 11, color: '#16a34a' }}>● After control</span>
          </div>

          {/* CIA numeric */}
          <div style={{ marginTop: 14 }}>
            {[
              { label: 'Confidentiality', before: analysis.original_cia.confidentiality, after: analysis.residual_cia.confidentiality, col: '#a78bfa' },
              { label: 'Integrity',       before: analysis.original_cia.integrity,       after: analysis.residual_cia.integrity,       col: '#fb923c' },
              { label: 'Availability',    before: analysis.original_cia.availability,    after: analysis.residual_cia.availability,    col: '#38bdf8' },
            ].map(({ label, before, after, col }) => (
              <div key={label} style={{ marginBottom: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                  <span style={{ color: col }}>{label}</span>
                  <span style={{ color: 'var(--text3)' }}>{before}/10 → <strong style={{ color: col }}>{after.toFixed(1)}/10</strong></span>
                </div>
                <div style={{ display: 'flex', gap: 4 }}>
                  <Bar value={before} color={col + '55'} style={{ flex: 1 }} />
                  <Bar value={after} color={col} style={{ flex: 1 }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Threat + Control info */}
      <div className="g2" style={{ marginBottom: 16 }}>
        <div className="card">
          <SectionTitle>Threat Details</SectionTitle>
          <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 4 }}>{threat.name}</div>
          <div style={{ fontSize: 11, color: 'var(--text3)', marginBottom: 8 }}>{threat.threat_id} · {threat.category} · {threat.tactic}</div>
          <div style={{ fontSize: 11, color: 'var(--text3)' }}>{threat.reference}</div>
        </div>
        <div className="card">
          <SectionTitle>Control Details</SectionTitle>
          <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 4 }}>{control.name}</div>
          <div style={{ fontSize: 11, color: 'var(--text3)', marginBottom: 8 }}>{control.control_id} · {control.category} · {control.type}</div>
          <div style={{ fontSize: 11, color: 'var(--text3)' }}>{control.framework_references}</div>
        </div>
      </div>

      <ImpactBox text={analysis.impact_text} />
    </div>
  )
}