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
  const { threat_profile, recommendations } = data
  const [open, setOpen] = useState(true)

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
          {threat_profile && (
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
                  { label: 'Severity', value: threat_profile.severity, max: 10, color: '#dc2626' },
                  { label: 'Likelihood', value: threat_profile.likelihood, max: 10, color: '#ea580c' },
                ].map(m => (
                  <div key={m.label}>
                    <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>{m.label}</div>
                    <div style={{ fontSize: 18, fontWeight: 700, color: m.color, marginBottom: 4 }}>
                      {m.value}/{m.max}
                    </div>
                    <Bar value={m.value} max={m.max} color={m.color} />
                  </div>
                ))}
              </div>
            </div>
          )}

          <SectionTitle>Recommended controls — priority order</SectionTitle>

          {recommendations && recommendations.length > 0 ? (
            recommendations.map((rec, i) => (
              <ControlCard key={rec.id} rec={rec} rank={i + 1} />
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
  const { control_profile, recommendations } = data
  const [open, setOpen] = useState(true)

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
          {control_profile && (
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
                  {control_profile.effectiveness}/100
                </div>
                <Bar value={control_profile.effectiveness} max={100} color="#3b82f6" />
              </div>
            </div>
          )}

          <SectionTitle>Mitigated threats — priority order</SectionTitle>

          {recommendations && recommendations.length > 0 ? (
            recommendations.map((rec, i) => (
              <ThreatCard key={rec.id} rec={rec} rank={i + 1} />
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
