import React, { useEffect, useState } from 'react'
import { getStats } from '../api/api'

export default function Dashboard() {
  const [stats, setStats] = useState(null)

  useEffect(() => {
    getStats().then(r => setStats(r.data)).catch(() => {})
  }, [])

  if (!stats) return null

  const tiles = [
    { label: 'Total Threats', value: stats.threats.total, sub: `${stats.threats.categories} categories` },
    { label: 'Total Controls', value: stats.controls.total, sub: `${stats.controls.categories} categories` },
    { label: 'Critical Threats', value: stats.threats.critical, color: '#dc2626' },
    { label: 'High Threats', value: stats.threats.high, color: '#ea580c' },
    { label: 'Medium Threats', value: stats.threats.medium, color: '#ca8a04' },
    { label: 'Avg Severity', value: stats.threats.avg_severity, color: '#3b82f6' },
  ]

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6,1fr)', gap: 10, marginBottom: 28 }}>
      {tiles.map(t => (
        <div key={t.label} className="card card-sm" style={{ textAlign: 'center' }}>
          <div style={{ fontSize: 22, fontWeight: 700, color: t.color || 'var(--text)', marginBottom: 2 }}>{t.value}</div>
          <div style={{ fontSize: 10, color: 'var(--text3)', textTransform: 'uppercase', letterSpacing: '.05em' }}>{t.label}</div>
          {t.sub && <div style={{ fontSize: 10, color: 'var(--text3)', marginTop: 2 }}>{t.sub}</div>}
        </div>
      ))}
    </div>
  )
}