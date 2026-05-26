import React, { useState } from 'react'
import { recommendControlsCustom, recommendThreatsCustom } from '../api/api'
import {
  RiskBadge, Bar, SectionTitle, Spinner, ImpactBox,
  riskColor, effColor, effLabel, ProbabilityRing, ScoreBadge, scoreToLevel
} from './Shared'

export default function UnknownInput() {
  const [inputType, setInputType] = useState('threat') // 'threat' | 'control'
  const [inputName, setInputName] = useState('')
  const [loading, setLoading] = useState(false)
  const [results, setResults] = useState(null)
  const [error, setError] = useState(null)

  const analyse = async () => {
    if (!inputName.trim()) {
      setError('Please enter a name')
      return
    }

    setLoading(true)
    setError(null)
    setResults(null)

    try {
      let res
      if (inputType === 'threat') {
        res = await recommendControlsCustom({ name: inputName })
      } else {
        res = await recommendThreatsCustom({ name: inputName })
      }
      setResults(res.data)
    } catch (err) {
      console.error('Prediction failed:', err)
      setError('ML prediction failed. Check backend terminal.')
    } finally {
      setLoading(false)
    }
  }

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !loading && inputName.trim()) {
      analyse()
    }
  }

  return (
    <div>
      {/* Input section */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ marginBottom: 16 }}>
          <div className="label">Input type</div>
          <div style={{ display: 'flex', gap: 8 }}>
            {[
              { value: 'threat', label: 'Unknown Threat', desc: 'Get control recommendations' },
              { value: 'control', label: 'Unknown Control', desc: 'Get threat recommendations' }
            ].map(opt => (
              <button key={opt.value}
                onClick={() => { setInputType(opt.value); setResults(null) }}
                style={{
                  padding: '10px 16px', borderRadius: 6, border: '1px solid',
                  cursor: 'pointer', fontSize: 13, fontWeight: 500, flex: 1,
                  background: inputType === opt.value ? 'var(--accent)' : 'var(--bg3)',
                  color: inputType === opt.value ? '#fff' : 'var(--text2)',
                  borderColor: inputType === opt.value ? 'var(--accent)' : 'var(--border)',
                }}>
                <div style={{ fontWeight: 600 }}>{opt.label}</div>
                <div style={{ fontSize: 11, opacity: 0.8, marginTop: 2 }}>{opt.desc}</div>
              </button>
            ))}
          </div>
        </div>

        <div>
          <div className="label">
            {inputType === 'threat' ? 'Threat description or name' : 'Control description or name'}
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <input
              type="text"
              placeholder={inputType === 'threat' 
                ? 'e.g., "Attackers steal user passwords through form submission"'
                : 'e.g., "Two-factor authentication via email"'}
              value={inputName}
              onChange={e => setInputName(e.target.value)}
              onKeyDown={handleKeyDown}
              style={{
                flex: 1,
                padding: '10px 12px',
                borderRadius: 6,
                border: '1px solid var(--border)',
                background: 'var(--bg2)',
                color: 'var(--text1)',
                fontSize: 14,
              }}
            />
            <button
              className="btn-primary"
              onClick={analyse}
              disabled={loading || !inputName.trim()}
              style={{ minWidth: 100 }}>
              {loading ? 'Predicting…' : 'Predict'}
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div style={{
          background: '#dc2626',
          color: '#fff',
          padding: '12px 16px',
          borderRadius: 6,
          marginBottom: 16,
          fontSize: 13,
        }}>
          ⚠️ {error}
        </div>
      )}

      {loading && <Spinner />}

      {!loading && results && inputType === 'threat' && (
        <ThreatPredictionResult data={results} inputName={inputName} />
      )}

      {!loading && results && inputType === 'control' && (
        <ControlPredictionResult data={results} inputName={inputName} />
      )}

      {!loading && !results && !error && (
        <div className="empty-state">
          <div className="icon">🤖</div>
          Enter a {inputType === 'threat' ? 'threat' : 'control'} and click Predict to get ML-powered recommendations
        </div>
      )}
    </div>
  )
}

function ThreatPredictionResult({ data, inputName }) {
  const [open, setOpen] = useState(true)
  
  // Handle both old and new API response formats
  const inferred_severity = data.inferred_severity_1_10 || data.inferred_severity || 5
  const inferred_likelihood = data.inferred_likelihood_1_10 || data.inferred_likelihood || 5
  const original_risk = data.original_risk || (inferred_severity * inferred_likelihood / 10)
  const residual_risk = data.residual_risk || original_risk * 0.5
  const suggestions = data.suggested_controls || data.recommendations || []

  return (
    <div className="card" style={{ marginBottom: 16, borderColor: '#ea580c' + '44' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 14, cursor: 'pointer' }}
        onClick={() => setOpen(o => !o)}>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>
            🤖 ML Prediction · Unknown Threat
          </div>
          <div style={{ fontSize: 17, fontWeight: 600, marginBottom: 4 }}>{inputName}</div>
        </div>
        <div style={{ color: 'var(--text3)', fontSize: 18 }}>{open ? '▾' : '▸'}</div>
      </div>

      {open && (
        <>
          <div style={{
            background: 'var(--bg3)',
            borderRadius: 8,
            padding: '14px 16px',
            marginBottom: 14,
            border: '1px solid var(--border)'
          }}>
            <div className="label">Predicted threat profile</div>
            <div className="g3" style={{ marginTop: 12 }}>
              {[
                { label: 'Severity', value: inferred_severity, max: 10, color: '#dc2626' },
                { label: 'Likelihood', value: inferred_likelihood, max: 10, color: '#ea580c' },
                { label: 'Original Risk', value: original_risk, max: 10, color: '#f59e0b' },
                { label: 'Residual Risk', value: residual_risk, max: 10, color: '#16a34a' },
              ].map(m => (
                <div key={m.label}>
                  <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>{m.label}</div>
                  <div style={{ fontSize: 18, fontWeight: 700, color: m.color, marginBottom: 4 }}>
                    {m.value.toFixed(1)}/{m.max}
                  </div>
                  <Bar value={m.value} max={m.max} color={m.color} />
                </div>
              ))}
            </div>
          </div>

          <SectionTitle>Recommended controls — priority order (ML score)</SectionTitle>

          {suggestions && suggestions.length > 0 ? (
            suggestions.map((rec, i) => (
              <UnknownControlCard key={rec.id || `unknown-${i}`} rec={rec} rank={i + 1} />
            ))
          ) : (
            <div style={{ color: 'var(--text3)', fontSize: 13, padding: '16px 0' }}>
              No recommendations available
            </div>
          )}
        </>
      )}
    </div>
  )
}

function ControlPredictionResult({ data, inputName }) {
  const [open, setOpen] = useState(true)
  
  // Handle both old and new API response formats
  const inferred_effectiveness = data.inferred_effectiveness_1_10 || data.inferred_effectiveness / 10 || 7.5
  const suggestions = data.suggested_threats || data.recommendations || []

  return (
    <div className="card" style={{ marginBottom: 16, borderColor: '#3b82f6' + '44' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 14, cursor: 'pointer' }}
        onClick={() => setOpen(o => !o)}>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>
            🤖 ML Prediction · Unknown Control
          </div>
          <div style={{ fontSize: 17, fontWeight: 600, marginBottom: 4 }}>{inputName}</div>
        </div>
        <div style={{ color: 'var(--text3)', fontSize: 18 }}>{open ? '▾' : '▸'}</div>
      </div>

      {open && (
        <>
          <div style={{
            background: 'var(--bg3)',
            borderRadius: 8,
            padding: '14px 16px',
            marginBottom: 14,
            border: '1px solid var(--border)'
          }}>
            <div className="label">Predicted control profile</div>
            <div style={{ marginTop: 12 }}>
              <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>Effectiveness</div>
              <div style={{ fontSize: 18, fontWeight: 700, color: '#3b82f6', marginBottom: 4 }}>
                {inferred_effectiveness.toFixed(1)}/10
              </div>
              <Bar value={inferred_effectiveness} max={10} color="#3b82f6" />
            </div>
          </div>

          <SectionTitle>Mitigated threats — priority order (ML score)</SectionTitle>

          {suggestions && suggestions.length > 0 ? (
            suggestions.map((rec, i) => (
              <UnknownThreatCard key={rec.id || `unknown-${i}`} rec={rec} rank={i + 1} />
            ))
          ) : (
            <div style={{ color: 'var(--text3)', fontSize: 13, padding: '16px 0' }}>
              No recommendations available
            </div>
          )}
        </>
      )}
    </div>
  )
}

function ControlCard({ rec, rank }) {
  const eColor = effColor(rec.effectiveness)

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
            <div style={{ fontSize: 11, color: 'var(--text3)' }}>{rec.category}</div>
          </div>
        </div>
        <div style={{ textAlign: 'right', flexShrink: 0 }}>
          <div style={{ fontSize: 10, color: 'var(--text3)' }}>Effectiveness</div>
          <div style={{ fontSize: 20, fontWeight: 700, color: eColor }}>{rec.effectiveness}/10</div>
        </div>
      </div>
    </div>
  )
}

function ThreatCard({ rec, rank }) {
  const riskColor_ = riskColor(scoreToLevel(rec.risk_score))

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
            <div style={{ fontSize: 11, color: 'var(--text3)' }}>{rec.category}</div>
          </div>
        </div>
        <div style={{ textAlign: 'right', flexShrink: 0 }}>
          <div style={{ fontSize: 10, color: 'var(--text3)' }}>Risk Score</div>
          <div style={{ fontSize: 20, fontWeight: 700, color: riskColor_ }}>{rec.risk_score.toFixed(1)}</div>
        </div>
      </div>
    </div>
  )
}

function UnknownControlCard({ rec, rank }) {
  const eColor = effColor(rec.effectiveness || 5)
  const mlScore = rec.ml_score || 0
  const residualRisk = rec.residual_risk || 0
  const probability = rec.probability || 0
  const riskReduction = rec.risk_reduction_pct || 0
  const relevance = rec.relevance_score || 0

  return (
    <div style={{
      background: 'var(--bg3)', borderRadius: 8, padding: '14px 16px',
      marginBottom: 10, border: '1px solid var(--border)'
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 10 }}>
        <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start', flex: 1 }}>
          <div className="rank">{rank}</div>
          <div style={{ flex: 1 }}>
            <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 2 }}>{rec.name}</div>
            <div style={{ fontSize: 11, color: 'var(--text3)' }}>{rec.category} {rec.is_real_world ? '- Real-world' : '- Dataset'}</div>
          </div>
        </div>
      </div>
      
      <div className="g4" style={{ marginTop: 8 }}>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>ML Score</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#3b82f6' }}>{mlScore.toFixed(2)}</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Effectiveness</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: eColor }}>{(rec.effectiveness || 5).toFixed(1)}/10</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Residual Risk</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: riskColor(scoreToLevel(residualRisk)) }}>{residualRisk.toFixed(1)}/10</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Probability</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: probability >= 90 ? '#16a34a' : '#ca8a04' }}>{probability.toFixed(1)}%</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Risk Reduction</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#16a34a' }}>{riskReduction.toFixed(1)}%</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Relevance</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#a78bfa' }}>{relevance.toFixed(1)}/10</div>
        </div>
      </div>
    </div>
  )
}

function UnknownThreatCard({ rec, rank }) {
  const severity = rec.severity || 5
  const likelihood = rec.likelihood || 5
  const mlScore = rec.ml_score || 0
  const residualRisk = rec.residual_risk || 0
  const probability = rec.probability || 0
  const riskReduction = rec.risk_reduction_pct || 0

  return (
    <div style={{
      background: 'var(--bg3)', borderRadius: 8, padding: '14px 16px',
      marginBottom: 10, border: '1px solid var(--border)'
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 10 }}>
        <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start', flex: 1 }}>
          <div className="rank">{rank}</div>
          <div style={{ flex: 1 }}>
            <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 2 }}>{rec.name}</div>
            <div style={{ fontSize: 11, color: 'var(--text3)' }}>{rec.category} {rec.is_real_world ? '- Real-world' : '- Dataset'}</div>
          </div>
        </div>
      </div>
      
      <div className="g4" style={{ marginTop: 8 }}>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Severity</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#dc2626' }}>{severity.toFixed(1)}/10</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Likelihood</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#ea580c' }}>{likelihood.toFixed(1)}/10</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>ML Score</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#3b82f6' }}>{mlScore.toFixed(2)}</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Residual Risk</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: riskColor(scoreToLevel(residualRisk)) }}>{residualRisk.toFixed(1)}/10</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Probability</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#ca8a04' }}>{probability.toFixed(1)}%</div>
        </div>
        <div>
          <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 3 }}>Risk Reduction</div>
          <div style={{ fontSize: 16, fontWeight: 700, color: '#16a34a' }}>{riskReduction.toFixed(1)}%</div>
        </div>
      </div>
    </div>
  )
}
