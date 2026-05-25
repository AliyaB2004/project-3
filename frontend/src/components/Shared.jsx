import React from 'react'

export function riskClass(label) {
  const l = label?.toLowerCase()
  if (l === 'critical') return 'badge-critical'
  if (l === 'high')     return 'badge-high'
  if (l === 'medium')   return 'badge-medium'
  return 'badge-low'
}

export function riskColor(label) {
  const l = label?.toLowerCase()
  if (l === 'critical') return '#dc2626'
  if (l === 'high')     return '#ea580c'
  if (l === 'medium')   return '#ca8a04'
  return '#16a34a'
}

export function effColor(eff) {
  if (eff >= 7.5) return '#16a34a'
  if (eff >= 5.5) return '#3b82f6'
  if (eff >= 3.5) return '#ca8a04'
  return '#dc2626'
}

export function effLabel(eff) {
  if (eff >= 7.5) return 'Excellent'
  if (eff >= 5.5) return 'Good'
  if (eff >= 3.5) return 'Fair'
  return 'Limited'
}

export function RiskBadge({ level }) {
  if (!level) return null
  return (
    <span className={`badge ${riskClass(level.label)}`}>
      {level.label}
    </span>
  )
}

export function ScoreBadge({ score }) {
  const level = scoreToLevel(score)
  return (
    <span className={`badge ${riskClass(level)}`}>
      {level} · {Number(score).toFixed(1)}
    </span>
  )
}

export function scoreToLevel(score) {
  if (score >= 8) return 'Critical'
  if (score >= 6) return 'High'
  if (score >= 4) return 'Medium'
  return 'Low'
}

export const selectInputStyles = {
  input: provided => ({ ...provided, color: '#f8fafc' }),
  singleValue: provided => ({ ...provided, color: '#f8fafc' }),
  placeholder: provided => ({ ...provided, color: '#bfc7d0' }),
}

export function Bar({ value, max = 10, color, height = 6, style = {} }) {
  const pct = Math.min(100, Math.round((value / max) * 100))
  return (
    <div className="bar-track" style={{ height, ...style }}>
      <div
        className="bar-fill"
        style={{ width: `${pct}%`, background: color, height }}
      />
    </div>
  )
}

export function ProbabilityRing({ value }) {
  const r = 30, circ = 2 * Math.PI * r
  const offset = circ - (value / 100) * circ
  const color = value >= 70 ? '#dc2626' : value >= 45 ? '#ea580c' : value >= 25 ? '#ca8a04' : '#16a34a'
  return (
    <svg width="80" height="80" style={{ flexShrink: 0 }}>
      <circle cx="40" cy="40" r={r} fill="none" stroke="#1e2535" strokeWidth="7" />
      <circle
        cx="40" cy="40" r={r} fill="none" stroke={color} strokeWidth="7"
        strokeDasharray={circ} strokeDashoffset={offset}
        strokeLinecap="round" transform="rotate(-90 40 40)"
        style={{ transition: 'stroke-dashoffset .6s ease' }}
      />
      <text x="40" y="44" textAnchor="middle" fill={color} fontSize="13" fontWeight="700">{value}%</text>
    </svg>
  )
}

export function SectionTitle({ children }) {
  return (
    <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text3)', textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 10 }}>
      {children}
    </div>
  )
}

export function Spinner() {
  return (
    <div style={{ display: 'flex', justifyContent: 'center', padding: '40px' }}>
      <div style={{
        width: 32, height: 32, border: '3px solid var(--border)',
        borderTop: '3px solid var(--accent)', borderRadius: '50%',
        animation: 'spin 0.7s linear infinite'
      }} />
      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  )
}

export function ImpactBox({ text }) {
  if (!text) return null
  return (
    <div className="impact-box" style={{ marginTop: 12 }}>
      <span style={{ color: 'var(--accent)', fontWeight: 600, marginRight: 6 }}>Impact analysis:</span>
      {text}
    </div>
  )
}