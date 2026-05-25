import React, { useEffect, useState } from 'react'
import Dashboard from './components/Dashboard'
import ThreatAnalysis from './components/ThreatAnalysis'
import ControlMapping from './components/ControlMapping'
import PairRisk from './components/PairRisk'
import OrgRisk from './components/OrgRisk'
import { Spinner } from './components/Shared'
import { getThreats, getControls, getThreatCats, getControlCats } from './api/api'

const TABS = [
  { id: 'threat',   label: '🔍  Threat Analysis',    desc: 'Threat → Top Controls' },
  { id: 'control',  label: '🛡️  Control Mapping',    desc: 'Control → Top Threats' },
  { id: 'pair',     label: '⚖️  Pair Risk Matrix',   desc: '1 Threat × 1 Control' },
  { id: 'org',      label: '🏢  Org Risk Score',     desc: 'Multi Threat + Control' },
]

export default function App() {
  const [tab, setTab] = useState('threat')
  const [threats, setThreats] = useState([])
  const [controls, setControls] = useState([])
  const [threatCats, setThreatCats] = useState([])
  const [controlCats, setControlCats] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    Promise.all([
      getThreats(),
      getControls(),
      getThreatCats(),
      getControlCats(),
    ])
      .then(([t, c, tc, cc]) => {
        setThreats(t.data.threats)
        setControls(c.data.controls)
        setThreatCats(tc.data.categories)
        setControlCats(cc.data.categories)
      })
      .catch(e => setError('Cannot reach API at localhost:8000. Is the FastAPI server running?'))
      .finally(() => setLoading(false))
  }, [])

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      {/* Header */}
      <header style={{
        background: 'var(--bg2)', borderBottom: '1px solid var(--border)',
        padding: '0 32px', position: 'sticky', top: 0, zIndex: 100,
        display: 'flex', alignItems: 'center', gap: 16, height: 56
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <svg width="26" height="26" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M12 2L4 6v6c0 5.25 3.5 10.15 8 11.35C16.5 22.15 20 17.25 20 12V6L12 2z" fill="#3b82f6" fillOpacity=".2" stroke="#3b82f6" strokeWidth="1.5"/>
            <path d="M9 12l2 2 4-4" stroke="#3b82f6" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
          </svg>
          <div>
            <div style={{ fontSize: 15, fontWeight: 700, letterSpacing: '-.01em' }}>CyberShield</div>
            <div style={{ fontSize: 9, color: 'var(--text3)', letterSpacing: '.08em', textTransform: 'uppercase', marginTop: -2 }}>
              Threat & Control Intelligence
            </div>
          </div>
        </div>

        <div style={{ flex: 1 }} />

        {/* Framework pills */}
        <div style={{ display: 'flex', gap: 6 }}>
          {['MITRE ATT&CK', 'OWASP', 'NIST SP 800-53', 'CIS v8.1', 'ISO 27001'].map(f => (
            <span key={f} style={{
              padding: '2px 8px', borderRadius: 12, fontSize: 9, fontWeight: 600,
              border: '1px solid var(--border2)', color: 'var(--text3)', letterSpacing: '.04em'
            }}>{f}</span>
          ))}
        </div>

        {/* Dataset info */}
        {!loading && !error && (
          <div style={{ fontSize: 11, color: 'var(--text3)', whiteSpace: 'nowrap' }}>
            <span style={{ color: 'var(--accent)' }}>{threats.length}</span> threats ·{' '}
            <span style={{ color: '#16a34a' }}>{controls.length}</span> controls
          </div>
        )}
      </header>

      {/* Main content */}
      <main style={{ flex: 1, padding: '24px 32px', maxWidth: 1200, margin: '0 auto', width: '100%' }}>
        {loading && (
          <div style={{ marginTop: 80 }}>
            <Spinner />
            <div style={{ textAlign: 'center', marginTop: 12, color: 'var(--text3)', fontSize: 13 }}>
              Loading threat intelligence database…
            </div>
          </div>
        )}

        {!loading && error && (
          <div style={{
            background: '#450a0a', border: '1px solid #dc262644', borderRadius: 10,
            padding: '20px 24px', marginTop: 40, color: '#dc2626', fontSize: 14
          }}>
            <div style={{ fontWeight: 700, marginBottom: 6 }}>⚠ API connection error</div>
            {error}
            <div style={{ marginTop: 10, fontSize: 12, color: '#fca5a5' }}>
              Run: <code style={{ background: '#000', padding: '2px 6px', borderRadius: 4 }}>
                cd backend &amp;&amp; uvicorn main:app --reload --port 8000
              </code>
            </div>
          </div>
        )}

        {!loading && !error && (
          <>
            {/* Dashboard stats */}
            <Dashboard />

            {/* Tabs */}
            <div className="tabs">
              {TABS.map(t => (
                <button key={t.id} className={`tab-btn${tab === t.id ? ' active' : ''}`}
                  onClick={() => setTab(t.id)}>
                  {t.label}
                </button>
              ))}
            </div>

            {/* Active tab subtitle */}
            <div style={{ marginBottom: 16, fontSize: 12, color: 'var(--text3)' }}>
              {TABS.find(t => t.id === tab)?.desc}
            </div>

            {tab === 'threat'   && <ThreatAnalysis  threats={threats} controls={controls} controlCats={controlCats} />}
            {tab === 'control'  && <ControlMapping  controls={controls} threats={threats} threatCats={threatCats} />}
            {tab === 'pair'     && <PairRisk         threats={threats}  controls={controls} />}
            {tab === 'org'      && <OrgRisk          threats={threats}  controls={controls} />}
          </>
        )}
      </main>

      {/* Footer */}
      <footer style={{ borderTop: '1px solid var(--border)', padding: '12px 32px', fontSize: 11, color: 'var(--text3)', display: 'flex', gap: 12 }}>
        <span>CyberShield v2.0 · ML engine: TF-IDF + Cosine Similarity + Category Affinity Weighting</span>
        <span style={{ marginLeft: 'auto' }}>FastAPI backend · React 18 frontend</span>
      </footer>
    </div>
  )
}