import React, { useState, useCallback } from 'react'
import CreatableSelect from 'react-select/creatable'
import { recommendControls, recommendControlsCustom, saveSelection as saveSelectionApi } from '../api/api'
import {
  RiskBadge, Bar, SectionTitle, Spinner, ImpactBox,
  riskColor, effColor, effLabel, ProbabilityRing, ScoreBadge, scoreToLevel, selectInputStyles
} from './Shared'

export default function ThreatAnalysis({ threats, controls, controlCats }) {
  const [mode, setMode]           = useState('single')   // 'single' | 'multi'
  const [selectedSingle, setSelSingle] = useState(null)
  const [selectedMulti, setSelMulti]   = useState([])
  const [topN, setTopN]           = useState(5)
  const [ctrlType, setCtrlType]   = useState('')
  const [customSev, setCustomSev] = useState(null)
  const [useCust, setUseCust]     = useState(false)
  const [loading, setLoading]     = useState(false)
  const [results, setResults]     = useState([])   // array of {threat, recommendations}

  const threatOptions = threats.map(t => ({
    value: t.id,
    label: `[${t.id}] ${t.name}`,
    meta: t
  }))
  const controlOptions = controls.map(c => ({
    value: c.id,
    label: `[${c.id}] ${c.name}`,
    meta: c
  }))

  const typeOptions = [
    { value: '', label: 'All types' },
    { value: 'Preventive', label: 'Preventive' },
    { value: 'Detective', label: 'Detective' },
    { value: 'Corrective', label: 'Corrective' },
    { value: 'Deterrent', label: 'Deterrent' },
  ]

  const normalizeUnknownThreat = (data) => {
    const inferredSeverity = data.inferred_severity || 5
    const inferredLikelihood = data.inferred_likelihood || 5
    const raw = (inferredSeverity * inferredLikelihood) / 10

    return {
      threat: {
        threat_id: data.input_name,
        id: data.input_name,
        name: data.input_name,
        category: data.inferred_category || 'Custom',
        severity: inferredSeverity,
        likelihood: inferredLikelihood,
        impact: '',
        impact_rating: inferredSeverity,
        severity_level: scoreToLevel(inferredSeverity),
        tactic: data.inferred_category || 'Custom',
        reference: data.input_name,
      },
      recommendations: (data.suggested_controls || []).map((ctrl) => {
        const eff = ctrl.effectiveness || 50
        const residual = Number((raw * (1 - eff / 100)).toFixed(1))
        return {
          control_id: ctrl.id,
          id: ctrl.id,
          name: ctrl.name,
          category: ctrl.category,
          type: ctrl.category,
          effectiveness: eff,
          effectiveness_1_5: Math.round(eff / 20),
          ml_score: Number(ctrl.effectiveness || 50),
          residual_risk: residual,
          risk_level: { label: scoreToLevel(residual) },
          probability: Math.min(100, 50 + eff / 2),
          framework_references: ctrl.source || '',
          impact_text: `Implementing ${ctrl.name} on ${data.input_name} is predicted to reduce risk from ${raw.toFixed(1)} to ${residual}.`, 
        }
      })
    }
  }

  const fetchThreatRecommendations = async (item) => {
    if (!item) return null
    if (item.meta) {
      const res = await recommendControls({
        threat_id: item.value,
        top_n: topN,
        control_type_filter: ctrlType || null,
        custom_severity: useCust ? Number(customSev) : null,
      })
      return res.data
    }

    const res = await recommendControlsCustom({ name: item.value.trim() })
    return normalizeUnknownThreat(res.data)
  }

  const analyse = useCallback(async () => {
    const selected = mode === 'single'
      ? selectedSingle ? [selectedSingle] : []
      : selectedMulti

    if (!selected.length) return

    setLoading(true)
    setResults([])

    try {
      const output = []

      for (const item of selected) {
        if (!item?.value?.toString().trim()) continue
        console.log('Calling backend for threat:', item.value)
        const result = await fetchThreatRecommendations(item)
        if (result) output.push(result)
      }

      setResults(output)
    } catch (err) {
      console.error('Recommendation failed:', err)
      alert('Backend recommendation failed. Check backend terminal.')
    } finally {
      setLoading(false)
    }
  }, [mode, selectedSingle, selectedMulti, topN, ctrlType, useCust, customSev])

  return (
    <div>
      {/* Controls row */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          {/* Mode toggle */}
          <div>
            <div className="label">Selection mode</div>
            <div style={{ display: 'flex', gap: 6 }}>
              {['single', 'multi'].map(m => (
                <button key={m} onClick={() => { setMode(m); setResults([]) }}
                  style={{
                    padding: '7px 16px', borderRadius: 6, border: '1px solid',
                    cursor: 'pointer', fontSize: 12, fontWeight: 500,
                    background: mode === m ? 'var(--accent)' : 'var(--bg3)',
                    color: mode === m ? '#fff' : 'var(--text2)',
                    borderColor: mode === m ? 'var(--accent)' : 'var(--border)',
                    transition: 'all .15s'
                  }}>
                  {m === 'single' ? 'Single Threat' : 'Multiple Threats'}
                </button>
              ))}
            </div>
          </div>

          {/* Threat selector */}
          <div style={{ flex: 1, minWidth: 260 }}>
            <div className="label">
              {mode === 'single' ? 'Select threat' : 'Select threats (multi)'}
            </div>
            {mode === 'single' ? (
              <CreatableSelect
                classNamePrefix="select"
                options={threatOptions}
                value={selectedSingle}
                onChange={v => { setSelSingle(v); setResults([]) }}
                placeholder="Search threat or type custom..."
                isSearchable
                isClearable
                styles={selectInputStyles}
                formatCreateLabel={input => `Use custom threat: "${input}"`}
              />
            ) : (
              <CreatableSelect
                classNamePrefix="select"
                options={threatOptions}
                value={selectedMulti}
                onChange={v => { setSelMulti(v || []); setResults([]) }}
                isMulti
                placeholder="Search and select threats..."
                isSearchable
                styles={selectInputStyles}
                formatCreateLabel={input => `Use custom threat: "${input}"`}
              />
            )}
          </div>

          {/* Top N */}
          <div style={{ minWidth: 130 }}>
            <div className="label">Top controls</div>
            <select value={topN} onChange={e => setTopN(+e.target.value)}>
              <option value={3}>Top 3</option>
              <option value={5}>Top 5</option>
              <option value={8}>Top 8</option>
              <option value={10}>Top 10</option>
            </select>
          </div>

          {/* Control type filter */}
          <div style={{ minWidth: 140 }}>
            <div className="label">Control type</div>
            <select value={ctrlType} onChange={e => setCtrlType(e.target.value)}>
              {typeOptions.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </div>

          {/* Analyse button */}
          <button className="btn-primary"
            style={{ minWidth: 100 }}
            disabled={loading || (mode === 'single' ? !selectedSingle : !selectedMulti.length)}
            onClick={analyse}>
            {loading ? 'Analysing…' : 'Analyse'}
          </button>
        </div>

        
      </div>

      {loading && <Spinner />}

      {!loading && results.length === 0 && (
        <div className="empty-state">
          <div className="icon">🔍</div>
          Select a threat and click Analyse to see ML-powered control recommendations
        </div>
      )}

      {!loading && results.map((res, ri) => (
        <ThreatResult key={res.threat.threat_id} data={res} index={ri} />
      ))}
    </div>
  )
}

function ThreatResult({ data, index }) {
  const { threat, recommendations } = data
  const [open, setOpen] = useState(true)
  const rl = threat.severity_level

  return (
    <div className="card" style={{ marginBottom: 16, borderColor: rl?.color + '44' }}>
      {/* Threat header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 14, cursor: 'pointer' }}
        onClick={() => setOpen(o => !o)}>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>
            {threat.threat_id} · {threat.category} · {threat.tactic}
          </div>
          <div style={{ fontSize: 17, fontWeight: 600, marginBottom: 4 }}>{threat.name}</div>
          <div style={{ fontSize: 10, color: 'var(--text3)' }}>{threat.reference}</div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexShrink: 0 }}>
          <RiskBadge level={rl} />
          <span style={{ color: 'var(--text3)', fontSize: 18 }}>{open ? '▾' : '▸'}</span>
        </div>
      </div>

      {open && (
        <>
          {/* CIA impacts */}
          <div className="g3" style={{ marginBottom: 16 }}>
            {[
              { k: 'impact_confidentiality', label: 'Confidentiality', col: '#a78bfa' },
              { k: 'impact_integrity',       label: 'Integrity',       col: '#fb923c' },
              { k: 'impact_availability',    label: 'Availability',    col: '#38bdf8' },
            ].map(({ k, label, col }) => (
              <div key={k} className="metric">
                <div className="metric-label">{label}</div>
                <div style={{ fontSize: 20, fontWeight: 700, color: col, marginBottom: 4 }}>
                  {threat[k]}<span style={{ fontSize: 12, color: 'var(--text3)' }}>/10</span>
                </div>
                <Bar value={threat[k]} color={col} />
              </div>
            ))}
          </div>

          <SectionTitle>Recommended controls — priority order (ML score)</SectionTitle>

          {recommendations.map((rec, i) => (
            <ControlCard key={rec.control_id} rec={rec} rank={i + 1} threatName={threat.name} threatSev={threat.severity} />
          ))}
        </>
      )}
    </div>
  )
}

function ControlCard({ rec, rank, threatName, threatSev }) {
  const [exp, setExp] = useState(false)
  const [saveLoading, setSaveLoading] = useState(false)
  const [saveMessage, setSaveMessage] = useState(null)
  const [duplicateResult, setDuplicateResult] = useState(null)
  const eColor = effColor(rec.effectiveness)

  const submitSelection = async (replaceExisting = false) => {
    if (!threatName || !rec.name) {
      setSaveMessage('Missing threat or control name.')
      return
    }

    setSaveLoading(true)
    setSaveMessage(null)
    setDuplicateResult(null)

    try {
      const res = await saveSelectionApi({
        threat_name: threatName,
        control_name: rec.name,
        replace_existing: replaceExisting,
      })
      const data = res.data
      if (data.status === 'duplicate') {
        setDuplicateResult(data)
        setSaveMessage(data.message)
      } else {
        const label = data.status === 'replaced' ? 'Replaced' : 'Saved'
        setSaveMessage(`${label} selection at ${data.selection.timestamp}`)
        setDuplicateResult(null)
      }
    } catch (err) {
      console.error('Save failed:', err)
      setSaveMessage('Unable to save selection. Check backend connection.')
    } finally {
      setSaveLoading(false)
    }
  }

  return (
    <div style={{
      background: 'var(--bg3)', borderRadius: 8, padding: '14px 16px',
      marginBottom: 10, border: '1px solid var(--border)'
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start', flex: 1 }}>
          <div className="rank">{rank}</div>
          <div style={{ flex: 1 }}>
            <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 2 }}>{rec.name}</div>
            <div style={{ fontSize: 11, color: 'var(--text3)' }}>{rec.category} · {rec.type}</div>
            <div style={{ fontSize: 10, color: 'var(--text3)', marginTop: 3 }}>{rec.framework_references}</div>
          </div>
        </div>
        <div style={{ textAlign: 'right', flexShrink: 0 }}>
          <div style={{ fontSize: 10, color: 'var(--text3)' }}>ML Score</div>
          <div style={{ fontSize: 20, fontWeight: 700 }}>{rec.ml_score.toFixed(1)}</div>
        </div>
      </div>

      {/* Metrics row */}
      <div className="g4" style={{ marginTop: 12 }}>
        {/* Effectiveness */}
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>Effectiveness</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: eColor, marginBottom: 4 }}>
            {rec.effectiveness}/10
            <span style={{ fontSize: 10, marginLeft: 4, color: eColor }}>{effLabel(rec.effectiveness)}</span>
          </div>
          <Bar value={rec.effectiveness} color={eColor} />
        </div>

        {/* Residual risk */}
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>Residual Risk</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: riskColor(rec.risk_level?.label), marginBottom: 4 }}>
            {rec.residual_risk.toFixed(1)}/10
          </div>
          <Bar value={rec.residual_risk} color={riskColor(rec.risk_level?.label)} />
        </div>

        {/* Risk reduction */}
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>Risk Reduction</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#16a34a', marginBottom: 4 }}>
            {rec.risk_reduction_pct}%
          </div>
          <Bar value={rec.risk_reduction_pct} max={100} color="#16a34a" />
        </div>

        {/* Probability */}
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 2 }}>Probability of success</div>
          <ProbabilityRing value={rec.probability} />
        </div>
      </div>

      {/* Residual level badge + Save button */}
      <div style={{ marginTop: 10, display: 'flex', gap: 8, alignItems: 'center' }}>
        <span style={{ fontSize: 10, color: 'var(--text3)' }}>Residual risk level:</span>
        <ScoreBadge score={rec.residual_risk} />
        <button onClick={() => setExp(e => !e)}
          style={{ background: 'none', border: 'none', color: 'var(--accent)', cursor: 'pointer', fontSize: 12 }}>
          {exp ? 'Hide impact ▲' : 'Show impact ▼'}
        </button>
        <button className="btn-primary" style={{ minWidth: 80, marginLeft: 'auto', padding: '6px 12px', fontSize: 12 }}
          disabled={saveLoading}
          onClick={() => submitSelection(false)}>
          {saveLoading ? '…' : '💾 Save'}
        </button>
      </div>

      {saveMessage && (
        <div style={{ marginTop: 10, color: '#f8fafc', background: '#1f2937', padding: '10px 12px', borderRadius: 6, fontSize: 12 }}>
          {saveMessage}
        </div>
      )}

      {duplicateResult && (
        <div style={{ marginTop: 10, padding: '10px', borderRadius: 6, background: '#332e2d', border: '1px solid #a855f7', fontSize: 12 }}>
          <div style={{ marginBottom: 8, color: '#f8fafc' }}><strong>Selection already made</strong></div>
          <div style={{ marginBottom: 10, color: '#c7d2fe', fontSize: 11 }}>
            This threat + control combination already exists.
          </div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <button className="btn-primary" style={{ minWidth: 80, padding: '5px 10px', fontSize: 11 }} onClick={() => submitSelection(true)}>
              Replace
            </button>
            <button className="btn-secondary" style={{ minWidth: 80, padding: '5px 10px', fontSize: 11 }} onClick={() => submitSelection(false)}>
              Save as new
            </button>
          </div>
        </div>
      )}

      {exp && <ImpactBox text={rec.impact_text} />}
    </div>
  )
}