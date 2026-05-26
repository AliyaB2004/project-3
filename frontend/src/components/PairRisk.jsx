import React, { useState, useCallback } from 'react'
import CreatableSelect from 'react-select/creatable'
import { riskPair } from '../api/api'
import {
  RiskBadge, Bar, SectionTitle, Spinner, ImpactBox,
  riskColor, effColor, ProbabilityRing, selectInputStyles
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
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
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
            {loading ? 'Analysing...' : 'Analyse Pair'}
          </button>
        </div>
      </div>

      {loading && <Spinner />}

      {!loading && !result && (
        <div className="empty-state">
          <div className="icon">Risk</div>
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

  return (
    <div>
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

      <div className="card" style={{ marginBottom: 16 }}>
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

        <div style={{ background: '#052e16', border: '1px solid #16a34a44', borderRadius: 8, padding: '10px 14px', fontSize: 13 }}>
          <span style={{ color: '#16a34a', fontWeight: 700 }}>{analysis.risk_reduction_pct}% reduced</span>
          <span style={{ color: 'var(--text2)', marginLeft: 8 }}>
            ({analysis.risk_reduction.toFixed(1)} pts) {analysis.inherent_risk_level?.label} to {analysis.residual_risk_level?.label}
          </span>
        </div>
      </div>

      <div className="g2" style={{ marginBottom: 16 }}>
        <div className="card">
          <SectionTitle>Threat Details</SectionTitle>
          <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 4 }}>{threat.name}</div>
          <div style={{ fontSize: 11, color: 'var(--text3)', marginBottom: 8 }}>{threat.threat_id} - {threat.category}</div>
          <div style={{ fontSize: 11, color: 'var(--text3)' }}>{threat.reference}</div>
        </div>
        <div className="card">
          <SectionTitle>Control Details</SectionTitle>
          <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 4 }}>{control.name}</div>
          <div style={{ fontSize: 11, color: 'var(--text3)', marginBottom: 8 }}>{control.control_id} - {control.category}</div>
          <div style={{ fontSize: 11, color: 'var(--text3)' }}>{control.framework_references}</div>
        </div>
      </div>

      <ImpactBox text={analysis.impact_text} />
    </div>
  )
}
