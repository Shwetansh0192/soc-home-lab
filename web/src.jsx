import React, { useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import {
  Activity, AlertTriangle, ArrowUpRight, CheckCircle2, ChevronRight, CircleDot, Clock,
  FileJson, Filter, LayoutDashboard, ListFilter, RefreshCw, Search, Server, Shield,
  ShieldAlert, Siren, Upload, X,
} from 'lucide-react'
import '@fontsource-variable/inter'
import './style.css'

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low']
const STATUSES = ['New', 'In review', 'Resolved']

const ago = ts => {
  const minutes = Math.max(0, Math.round((Date.now() / 1000 - ts) / 60))
  if (minutes < 60) return `${minutes}m ago`
  if (minutes < 1440) return `${Math.round(minutes / 60)}h ago`
  return `${Math.round(minutes / 1440)}d ago`
}

function Badge({ severity }) {
  return <span className={`sev ${severity.toLowerCase()}`}><i />{severity}</span>
}

function Stat({ icon: Icon, label, value, hint, tone }) {
  return <div className={`stat ${tone || ''}`}>
    <div className="stat-icon"><Icon size={18} /></div>
    <p>{label}</p>
    <strong>{value}</strong>
    <small>{hint}</small>
  </div>
}

function Distribution({ alerts }) {
  const max = Math.max(1, ...SEVERITIES.map(s => alerts.filter(a => a.severity === s).length))
  return <div className="dist">
    {SEVERITIES.map(s => {
      const count = alerts.filter(a => a.severity === s).length
      return <div className="dist-row" key={s}>
        <span>{s}</span>
        <div className="track"><div className={s.toLowerCase()} style={{ width: `${count / max * 100}%` }} /></div>
        <b>{count}</b>
      </div>
    })}
  </div>
}

function Detail({ alert, onClose, onSave }) {
  const [status, setStatus] = useState(alert.status)
  const [note, setNote] = useState(alert.note || '')
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  useEffect(() => {
    const onKey = e => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  async function save() {
    setSaving(true)
    try {
      await onSave(alert.id, { status, note })
      setSaved(true)
      setTimeout(() => setSaved(false), 1800)
    } finally { setSaving(false) }
  }
  return <aside className="detail">
    <div className="detail-head"><div><span className="eyebrow">Alert #{alert.id}</span><h2>{alert.title}</h2></div>
      <button className="icon" aria-label="Close detail" onClick={onClose}><X size={18} /></button></div>
    <div className="detail-meta"><Badge severity={alert.severity} /><span className="chip">{alert.source}</span><span className="chip">{alert.reference}</span></div>
    <dl>
      <div><dt>Host</dt><dd>{alert.host}</dd></div>
      <div><dt>Observed</dt><dd>{new Date(alert.timestamp * 1000).toLocaleString()}</dd></div>
      <div><dt>ATT&CK</dt><dd>{alert.technique ? <a href={`https://attack.mitre.org/techniques/${alert.technique.replace('.', '/')}/`} target="_blank" rel="noreferrer">{alert.technique} <ArrowUpRight size={12} /></a> : 'Not mapped'}</dd></div>
    </dl>
    <label className="field">Triage status
      <select value={status} onChange={e => setStatus(e.target.value)}>{STATUSES.map(s => <option key={s}>{s}</option>)}</select>
    </label>
    <label className="field">Investigation notes
      <textarea rows={6} maxLength={2000} value={note} onChange={e => setNote(e.target.value)} placeholder="What did you check? Scope, evidence, next step…" />
    </label>
    <button className="primary" onClick={save} disabled={saving}>{saving ? 'Saving…' : saved ? <><CheckCircle2 size={16} /> Saved</> : 'Save triage'}</button>
  </aside>
}

function Importer({ onDone, onClose }) {
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState(null)
  async function send() {
    setBusy(true); setMessage(null)
    try {
      let events
      try { events = JSON.parse(text) } catch { throw Error('That is not valid JSON.') }
      if (!Array.isArray(events)) events = [events]
      const res = await fetch('/api/import', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ events }) })
      const data = await res.json()
      if (!res.ok) throw Error(data.detail)
      setMessage({ ok: true, text: `Imported ${data.imported} event${data.imported === 1 ? '' : 's'} · ${data.duplicates} duplicate${data.duplicates === 1 ? '' : 's'} skipped` })
      onDone()
    } catch (e) { setMessage({ ok: false, text: e.message }) } finally { setBusy(false) }
  }
  return <div className="modal-wrap" onClick={e => e.target === e.currentTarget && onClose()}>
    <div className="modal">
      <div className="row"><div><span className="eyebrow">Ingest</span><h2>Import telemetry</h2></div><button className="icon" aria-label="Close import" onClick={onClose}><X size={18} /></button></div>
      <p className="lede">Paste Windows Security event JSON or Security Onion alerts. Nothing is written unless every record is valid.</p>
      <textarea className="json" rows={9} spellCheck={false} value={text} onChange={e => setText(e.target.value)}
        placeholder={'[{"@timestamp":"2026-12-17T09:12:00Z","winlog":{"event_id":1102},"host":{"name":"DC-01"}}]'} />
      {message && <p className={message.ok ? 'ok' : 'bad'}>{message.text}</p>}
      <div className="modal-actions">
        <button className="ghost" onClick={() => setText('[{"@timestamp":"2026-12-17T09:12:00Z","winlog":{"event_id":4728},"host":{"name":"DC-01"}},{"@timestamp":"2026-12-17T09:20:00Z","alert":{"signature":"Possible credential dumping","severity":1,"signature_id":9001},"dest_ip":"10.42.20.15"}]')}>Use example</button>
        <button className="primary" disabled={busy || !text.trim()} onClick={send}><Upload size={16} />{busy ? 'Validating…' : 'Import events'}</button>
      </div>
    </div>
  </div>
}

function App() {
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState(null)
  const [importing, setImporting] = useState(false)
  const [severity, setSeverity] = useState('All')
  const [status, setStatus] = useState('All')
  const [query, setQuery] = useState('')
  const [refreshed, setRefreshed] = useState(new Date())

  async function load() {
    setLoading(true); setError('')
    try {
      const res = await fetch('/api/alerts')
      if (!res.ok) throw Error('Could not load alerts.')
      setAlerts(await res.json())
      setRefreshed(new Date())
    } catch (e) { setError(e.message) } finally { setLoading(false) }
  }
  useEffect(() => { load() }, [])

  const visible = useMemo(() => alerts.filter(a =>
    (severity === 'All' || a.severity === severity) &&
    (status === 'All' || a.status === status) &&
    (!query || `${a.title} ${a.host} ${a.reference} ${a.technique || ''}`.toLowerCase().includes(query.toLowerCase()))
  ), [alerts, severity, status, query])

  const open = alerts.filter(a => a.status !== 'Resolved')
  const urgent = open.filter(a => a.severity === 'Critical' || a.severity === 'High')
  const triaged = alerts.filter(a => a.status !== 'New').length
  const coverage = alerts.length ? Math.round(triaged / alerts.length * 100) : 0

  async function save(id, review) {
    const res = await fetch(`/api/alerts/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(review) })
    if (!res.ok) throw Error('Could not save triage.')
    setAlerts(list => list.map(a => a.id === id ? { ...a, ...review } : a))
    setSelected(sel => sel && sel.id === id ? { ...sel, ...review } : sel)
  }

  return <div className="shell">
    <nav className="rail">
      <div className="logo"><Shield size={22} /><b>Watchtower</b></div>
      <div className="rail-items">
        <a className="active"><LayoutDashboard size={18} />Overview</a>
        <a onClick={() => document.getElementById('queue').scrollIntoView({ behavior: 'smooth' })}><Siren size={18} />Alert queue<span>{open.length}</span></a>
        <a onClick={() => setImporting(true)}><FileJson size={18} />Ingest</a>
        <a href="/docs" target="_blank" rel="noreferrer"><Activity size={18} />API</a>
      </div>
      <div className="rail-foot"><Server size={16} /><div><b>AWS VPC lab</b><span>Monitoring zone · ap-south-1</span></div></div>
    </nav>

    <main>
      <header>
        <div><span className="eyebrow">Security operations</span><h1>Detection overview</h1></div>
        <div className="head-actions">
          <span className="live"><i />{alerts.length && alerts.every(a => a.demo) ? 'Demo dataset' : 'Live mix'}</span>
          <button className="ghost" onClick={load}><RefreshCw size={15} className={loading ? 'spin' : ''} />Refresh</button>
          <button className="primary" onClick={() => setImporting(true)}><Upload size={15} />Import</button>
        </div>
      </header>

      {error && <div className="banner"><AlertTriangle size={16} />{error}</div>}

      <section className="stats">
        <Stat icon={Siren} label="Open alerts" value={open.length} hint={`${alerts.length} total in queue`} />
        <Stat icon={ShieldAlert} label="Needs attention" value={urgent.length} hint="Critical and high severity" tone="warn" />
        <Stat icon={CheckCircle2} label="Triage coverage" value={`${coverage}%`} hint={`${triaged} of ${alerts.length} reviewed`} tone="good" />
        <Stat icon={Clock} label="Last sync" value={refreshed.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} hint="SQLite local store" />
      </section>

      <section className="grid">
        <div className="panel">
          <div className="panel-head"><div><h2>Severity mix</h2><p>All alerts in the current dataset</p></div><ListFilter size={18} /></div>
          <Distribution alerts={alerts} />
          <div className="sources">
            <div><span className="dot win" />Windows Security <b>{alerts.filter(a => a.source === 'Windows').length}</b></div>
            <div><span className="dot ids" />Security Onion <b>{alerts.filter(a => a.source === 'Security Onion').length}</b></div>
          </div>
        </div>
        <div className="panel">
          <div className="panel-head"><div><h2>ATT&CK coverage</h2><p>Techniques seen in mapped alerts</p></div><Shield size={18} /></div>
          <div className="techniques">
            {Object.entries(alerts.filter(a => a.technique).reduce((acc, a) => ({ ...acc, [a.technique]: (acc[a.technique] || 0) + 1 }), {}))
              .sort((a, b) => b[1] - a[1]).slice(0, 6).map(([code, n]) => <div key={code}>
                <a href={`https://attack.mitre.org/techniques/${code.replace('.', '/')}/`} target="_blank" rel="noreferrer">{code} <ArrowUpRight size={12} /></a>
                <div className="track"><div style={{ width: `${n / 6 * 100}%` }} /></div><b>{n}</b>
              </div>)}
            {!alerts.some(a => a.technique) && <p className="empty">No mapped techniques yet.</p>}
          </div>
        </div>
      </section>

      <section className="panel queue" id="queue">
        <div className="panel-head">
          <div><h2>Alert queue</h2><p>{visible.length} of {alerts.length} alerts shown</p></div>
          <div className="filters">
            <label className="search"><Search size={15} /><input placeholder="Search host, title, rule…" value={query} onChange={e => setQuery(e.target.value)} /></label>
            <label className="select"><Filter size={14} /><select value={severity} onChange={e => setSeverity(e.target.value)}>{['All', ...SEVERITIES].map(s => <option key={s}>{s}</option>)}</select></label>
            <label className="select"><CircleDot size={14} /><select value={status} onChange={e => setStatus(e.target.value)}>{['All', ...STATUSES].map(s => <option key={s}>{s}</option>)}</select></label>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>Alert</th><th>Host</th><th>Source</th><th>Observed</th><th>Status</th><th /></tr></thead>
            <tbody>
              {visible.map(a => <tr key={a.id} onClick={() => setSelected(a)} tabIndex={0} onKeyDown={e => e.key === 'Enter' && setSelected(a)}>
                <td><Badge severity={a.severity} /></td>
                <td><b>{a.title}</b><small>{a.reference}{a.technique ? ` · ${a.technique}` : ''}</small></td>
                <td className="mono">{a.host}</td>
                <td><span className="chip">{a.source}</span>{a.demo && <em className="demo-tag">demo</em>}</td>
                <td className="muted">{ago(a.timestamp)}</td>
                <td><span className={`state ${a.status.replace(' ', '-').toLowerCase()}`}>{a.status}</span></td>
                <td><ChevronRight size={15} /></td>
              </tr>)}
            </tbody>
          </table>
          {!visible.length && <p className="empty">{loading ? 'Loading alerts…' : 'No alerts match these filters.'}</p>}
        </div>
      </section>

      <footer>Defensive training lab · Synthetic data · Import only telemetry you are authorised to process.</footer>
    </main>

    {selected && <Detail alert={selected} onClose={() => setSelected(null)} onSave={save} />}
    {importing && <Importer onClose={() => setImporting(false)} onDone={load} />}
  </div>
}
createRoot(document.getElementById('root')).render(<App />)
