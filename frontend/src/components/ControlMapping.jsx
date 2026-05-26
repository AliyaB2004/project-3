import React, { useState, useCallback } from 'react'
import CreatableSelect from 'react-select/creatable'
import { recommendThreats, recommendThreatsCustom, saveSelection as saveSelectionApi } from '../api/api'
import {
  RiskBadge, Bar, SectionTitle, Spinner, ImpactBox,
  riskColor, effColor, effLabel, ProbabilityRing, ScoreBadge, selectInputStyles
} from './Shared'

export default function ControlMapping({ controls, threats, threatCats }) {
  const [mode, setMode]         = useState('single')
  const [selSingle, setSelSingle] = useState(null)
  const [selMulti, setSelMulti]   = useState([])
  const [topN, setTopN]         = useState(5)
  const [catFilter, setCatFilter] = useState('')
  const [loading, setLoading]   = useState(false)
  const [results, setResults]   = useState([])

  const ctrlOptions = controls.map(c => ({
    value: c.id,
    label: `[${c.id}] ${c.name}`,
    meta: c
  }))

  const threatOptions = threats.map(t => ({
    value: t.id,
    label: `[${t.id}] ${t.name}`,
    meta: t
  }))

  const catOptions = [
    { value: '', label: 'All threat categories' },
    ...threatCats.map(c => ({ value: c, label: c }))
  ]

  const normalizeUnknownControl = (data) => {
    const effectiveness = data.inferred_effectiveness_1_10 || ((data.inferred_effectiveness || 75) / 10)
    return {
      control: {
        control_id: data.input_name,
        id: data.input_name,
        name: data.input_name,
        category: data.inferred_category || 'Custom',
        type: data.inferred_category || 'Custom',
        effectiveness: Number(effectiveness.toFixed(1)),
        effectiveness_1_5: Math.round((data.inferred_effectiveness || 75) / 20),
        framework_references: '',
      },
      recommendations: (data.suggested_threats || []).map((thr) => ({
        threat_id: thr.id,
        id: thr.id,
        name: thr.name,
        category: thr.category,
        severity: thr.severity,
        likelihood: thr.likelihood,
        impact: thr.impact,
        impact_rating: thr.impact_rating,
        reference: thr.id,
        ml_score: Number(thr.ml_score || thr.risk_weight || 0),
        residual_risk: Number((thr.residual_risk ?? thr.risk_weight ?? 0).toFixed(1)),
        risk_level: {
          label: thr.risk_level?.label || thr.risk_level || 'Medium',
        },
        probability: thr.probability ?? Math.min(100, (thr.probability_1_5 || 3) * 20),
        effectiveness: Number(effectiveness.toFixed(1)),
        impact_text: thr.impact || `Predicted threat risk for ${data.input_name}`,
      })),
    }
  }

  const fetchControlRecommendations = async (item) => {
    if (!item) return null
    if (item.meta) {
      const res = await recommendThreats({
        control_id: item.value,
        top_n: topN,
        threat_cat_filter: catFilter || null,
      })
      return res.data
    }
    const res = await recommendThreatsCustom({ name: item.value.trim() })
    return normalizeUnknownControl(res.data)
  }

  const analyse = useCallback(async () => {
    const selected = mode === 'single'
      ? selSingle ? [selSingle] : []
      : selMulti

    if (!selected.length) return

    setLoading(true)
    setResults([])

    try {
      const output = []

      for (const item of selected) {
        if (!item?.value?.toString().trim()) continue
        console.log('Calling backend for control:', item.value)
        const result = await fetchControlRecommendations(item)
        if (result) {
          result.recommendations = [...(result.recommendations || [])]
            .sort((a, b) => Number(b.ml_score || b.priority_score || 0) - Number(a.ml_score || a.priority_score || 0))
            .map((rec, idx) => ({ ...rec, rank: idx + 1 }))
          output.push(result)
        }
      }

      setResults(output)
    } catch (err) {
      console.error('Threat recommendation failed:', err)
      alert('Backend recommendation failed. Check backend terminal.')
    } finally {
      setLoading(false)
    }
  }, [mode, selSingle, selMulti, topN, catFilter])

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          {/* Mode */}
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
                  }}>
                  {m === 'single' ? 'Single Control' : 'Multiple Controls'}
                </button>
              ))}
            </div>
          </div>

          {/* Control selector */}
          <div style={{ flex: 1, minWidth: 260 }}>
            <div className="label">{mode === 'single' ? 'Select control' : 'Select controls (multi)'}</div>
            {mode === 'single' ? (
              <CreatableSelect classNamePrefix="select" options={ctrlOptions}
                value={selSingle} onChange={v => { setSelSingle(v); setResults([]) }}
                placeholder="Search control or type custom..." isSearchable isClearable
                styles={selectInputStyles}
                formatCreateLabel={input => `Use custom control: "${input}"`} />
            ) : (
              <CreatableSelect classNamePrefix="select" options={ctrlOptions}
                value={selMulti} onChange={v => { setSelMulti(v || []); setResults([]) }}
                isMulti placeholder="Search and select controls..." isSearchable
                styles={selectInputStyles}
                formatCreateLabel={input => `Use custom control: "${input}"`} />
            )}
          </div>

          {/* Top N */}
          <div style={{ minWidth: 130 }}>
            <div className="label">Top threats</div>
            <select value={topN} onChange={e => setTopN(+e.target.value)}>
              <option value={3}>Top 3</option>
              <option value={5}>Top 5</option>
              <option value={8}>Top 8</option>
              <option value={10}>Top 10</option>
            </select>
          </div>

          {/* Category filter */}
          <div style={{ minWidth: 180 }}>
            <div className="label">Threat category</div>
            <select value={catFilter} onChange={e => setCatFilter(e.target.value)}>
              {catOptions.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </div>

          <button className="btn-primary" style={{ minWidth: 100 }}
            disabled={loading || (mode === 'single' ? !selSingle : !selMulti.length)}
            onClick={analyse}>
            {loading ? 'Analysing…' : 'Analyse'}
          </button>
        </div>
      </div>

      {loading && <Spinner />}

      {!loading && results.length === 0 && (
        <div className="empty-state">
          <div className="icon">🛡️</div>
          Select a control and click Analyse to see which threats it best mitigates
        </div>
      )}

      {!loading && results.map(res => (
        <ControlResult key={res.control.control_id} data={res} />
      ))}
    </div>
  )
}

function ControlResult({ data }) {
  const { control, recommendations } = data
  const [open, setOpen] = useState(true)
  const typeColors = { Preventive: '#3b82f6', Detective: '#a78bfa', Corrective: '#fb923c', Deterrent: '#34d399' }

  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 14, cursor: 'pointer' }}
        onClick={() => setOpen(o => !o)}>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>{control.control_id} · {control.category}</div>
          <div style={{ fontSize: 17, fontWeight: 600, marginBottom: 4 }}>{control.name}</div>
          <div style={{ fontSize: 10, color: 'var(--text3)' }}>{control.framework_references}</div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <span style={{ background: typeColors[control.type] + '22', color: typeColors[control.type], padding: '3px 10px', borderRadius: 20, fontSize: 11, fontWeight: 600 }}>
            {control.type}
          </span>
          <span style={{ color: 'var(--text3)', fontSize: 18 }}>{open ? '▾' : '▸'}</span>
        </div>
      </div>

      {open && (
        <>
          <SectionTitle>Threats this control best mitigates — by ML score</SectionTitle>
          {recommendations.map((rec, i) => (
            <ThreatCard key={rec.threat_id} rec={rec} rank={i + 1} controlName={control.name} />
          ))}
        </>
      )}
    </div>
  )
}

function ThreatCard({ rec, rank, controlName }) {
  const [exp, setExp] = useState(false)
  const [saveLoading, setSaveLoading] = useState(false)
  const [saveMessage, setSaveMessage] = useState(null)
  const [duplicateResult, setDuplicateResult] = useState(null)
  const eColor = effColor(rec.effectiveness)
  const sColor = riskColor(rec.risk_level?.label)
  const rColor = riskColor(rec.residual_risk_level?.label)

  const submitSelection = async (replaceExisting = false) => {
    if (!rec.name || !controlName) {
      setSaveMessage('Missing threat or control name.')
      return
    }

    setSaveLoading(true)
    setSaveMessage(null)
    setDuplicateResult(null)

    try {
      const res = await saveSelectionApi({
        threat_name: rec.name,
        control_name: controlName,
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
        <div style={{ display: 'flex', gap: 10, flex: 1 }}>
          <div className="rank">{rank}</div>
          <div>
            <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 2 }}>{rec.name}</div>
            <div style={{ fontSize: 11, color: 'var(--text3)' }}>{rec.category} · {rec.reference}</div>
          </div>
        </div>
        <div style={{ textAlign: 'right', flexShrink: 0 }}>
          <RiskBadge level={rec.risk_level} />
          <div style={{ fontSize: 10, color: 'var(--text3)', marginTop: 6 }}>ML Score</div>
          <div style={{ fontSize: 18, fontWeight: 700 }}>{Number(rec.ml_score || 0).toFixed(1)}</div>
          {rec.fit_score !== undefined && (
            <div style={{ fontSize: 10, color: 'var(--text3)' }}>Fit {Number(rec.fit_score).toFixed(1)}/10</div>
          )}
        </div>
      </div>

      <div className="g4" style={{ marginTop: 12 }}>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>Threat Severity</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: sColor, marginBottom: 4 }}>{rec.severity}/10</div>
          <Bar value={rec.severity} color={sColor} />
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>Effectiveness</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: eColor, marginBottom: 4 }}>
            {rec.effectiveness}/10 <span style={{ fontSize: 10, color: eColor }}>{effLabel(rec.effectiveness)}</span>
          </div>
          {rec.adjusted_effectiveness_pct !== undefined && (
            <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>
              Applied: {Number(rec.adjusted_effectiveness_pct).toFixed(1)}%
            </div>
          )}
          <Bar value={rec.effectiveness} color={eColor} />
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>Residual Risk</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: rColor, marginBottom: 4 }}>{rec.residual_risk.toFixed(1)}/10</div>
          <Bar value={rec.residual_risk} color={rColor} />
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 2 }}>Probability</div>
          <ProbabilityRing value={rec.probability} />
        </div>
      </div>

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
