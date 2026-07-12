import { useState, useEffect, useCallback, useRef } from "react";
import { Shield, AlertTriangle, Activity, Terminal, CheckCircle, XCircle, Eye, Zap, RefreshCw, ChevronDown, ChevronUp, Info, Ban } from "lucide-react";

const API = "http://localhost:8000";

const SEV = {
  CRITICAL: { color: "#FF3B3B", bg: "#2A0A0A", border: "#FF3B3B40" },
  HIGH:     { color: "#FF6B35", bg: "#2A1200", border: "#FF6B3540" },
  MEDIUM:   { color: "#FFD700", bg: "#2A2200", border: "#FFD70040" },
  LOW:      { color: "#00FF87", bg: "#002A15", border: "#00FF8740" },
  INFO:     { color: "#6B7EFF", bg: "#0A0F2A", border: "#6B7EFF40" },
};

const BADGE = ({ severity }) => {
  const s = SEV[severity] || SEV.INFO;
  return (
    <span style={{ background: s.bg, color: s.color, border: `1px solid ${s.border}`, borderRadius: 4, padding: "2px 8px", fontSize: 11, fontWeight: 700, letterSpacing: 1 }}>
      {severity || "UNKNOWN"}
    </span>
  );
};

// ── Toast Notification System ─────────────────────────────────────
const TOAST_ICONS = {
  CRITICAL: "🔴",
  HIGH: "🟠",
  MEDIUM: "🟡",
  LOW: "🟢",
  block: "🚫",
  hitl: "👁",
  info: "ℹ️",
};

function ToastContainer({ toasts, onDismiss }) {
  return (
    <div style={{ position: "fixed", bottom: 24, right: 24, zIndex: 9999, display: "flex", flexDirection: "column-reverse", gap: 10, maxWidth: 380 }}>
      {toasts.map(t => (
        <div key={t.id} style={{
          background: t.type === "CRITICAL" ? "#2A0A0A" : t.type === "HIGH" ? "#2A1200" : t.type === "block" ? "#1A0A00" : "#0D1220",
          border: `1px solid ${t.type === "CRITICAL" ? "#FF3B3B" : t.type === "HIGH" ? "#FF6B35" : t.type === "block" ? "#FF3B3B" : "#1E2D45"}`,
          borderLeft: `4px solid ${t.type === "CRITICAL" ? "#FF3B3B" : t.type === "HIGH" ? "#FF6B35" : t.type === "block" ? "#FF3B3B" : "#00D4FF"}`,
          borderRadius: 8, padding: "12px 14px", cursor: "pointer",
          animation: "slideIn 0.3s ease-out",
          boxShadow: t.type === "CRITICAL" ? "0 0 20px #FF3B3B33" : t.type === "block" ? "0 0 20px #FF3B3B22" : "0 4px 20px #00000066",
        }} onClick={() => onDismiss(t.id)}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
            <span style={{ fontSize: 14 }}>{TOAST_ICONS[t.type] || "ℹ️"}</span>
            <span style={{ fontSize: 12, fontWeight: 700, color: t.type === "CRITICAL" ? "#FF3B3B" : t.type === "HIGH" ? "#FF6B35" : t.type === "block" ? "#FF8080" : "#00D4FF", textTransform: "uppercase", letterSpacing: 1 }}>
              {t.title}
            </span>
          </div>
          <p style={{ fontSize: 12, color: "#B0C4D8", margin: 0, lineHeight: 1.5 }}>{t.message}</p>
        </div>
      ))}
    </div>
  );
}

const TABS = ["Dashboard", "Live Feed", "HITL Queue", "Audit Trail", "Manual Triage"];

export default function App() {
  const [tab, setTab]             = useState("Dashboard");
  const [stats, setStats]         = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [hitl, setHitl]           = useState([]);
  const [audit, setAudit]         = useState([]);
  const [agentStatus, setAgentStatus] = useState(null);
  const [expanded, setExpanded]   = useState({});
  const [triggerMsg, setTriggerMsg] = useState(null);
  const [toasts, setToasts]       = useState([]);
  const prevIncidents             = useRef([]);
  const prevHitl                  = useRef([]);
  const toastId                   = useRef(0);

  // Manual triage state
  const [form, setForm]           = useState({ title: "", description: "", alert_type: "brute_force", source_ip: "", destination_ip: "", file_hash: "", raw_log: "" });
  const [manualResult, setManualResult] = useState(null);
  const [manualLoading, setManualLoading] = useState(false);
  const [manualError, setManualError]   = useState(null);

  const addToast = useCallback((type, title, message, duration = 6000) => {
    const id = ++toastId.current;
    setToasts(p => [...p, { id, type, title, message }]);
    setTimeout(() => setToasts(p => p.filter(t => t.id !== id)), duration);
  }, []);

  const dismissToast = (id) => setToasts(p => p.filter(t => t.id !== id));

  const fetchAll = useCallback(async () => {
    try {
      const [s, i, h, a, ag] = await Promise.all([
        fetch(`${API}/stats`).then(r => r.json()),
        fetch(`${API}/incidents?limit=30`).then(r => r.json()),
        fetch(`${API}/hitl`).then(r => r.json()),
        fetch(`${API}/audit?limit=60`).then(r => r.json()),
        fetch(`${API}/agent/status`).then(r => r.json()),
      ]);

      // Detect new incidents and fire toasts
      const prevIds = new Set(prevIncidents.current.map(x => x.id));
      const newOnes = i.filter(x => !prevIds.has(x.id));
      newOnes.forEach(inc => {
        const sev = inc.severity;
        if (sev === "CRITICAL") {
          addToast("CRITICAL", "⚠ Critical Threat Detected", `${inc.title} — ${inc.source_ip || "unknown source"}`, 10000);
        } else if (sev === "HIGH") {
          addToast("HIGH", "High Severity Alert", `${inc.title} — ${inc.source_ip || "unknown source"}`, 8000);
        }
        if (inc.action_taken?.includes("auto-blocked") || inc.action_taken?.includes("AUTO-BLOCKED")) {
          addToast("block", "IP Auto-Blocked", `${inc.source_ip} blocked at perimeter by agent`, 8000);
        }
      });

      // Detect new HITL items
      const prevHitlIds = new Set(prevHitl.current.map(x => x.id));
      const newHitl = h.filter(x => !prevHitlIds.has(x.id));
      newHitl.forEach(item => {
        addToast("hitl", "Analyst Review Required", `${item.title} — awaiting your decision`, 8000);
      });

      prevIncidents.current = i;
      prevHitl.current = h;
      setStats(s); setIncidents(i); setHitl(h); setAudit(a); setAgentStatus(ag);
    } catch {}
  }, [addToast]);

  useEffect(() => {
    fetchAll();
    const t = setInterval(fetchAll, 10000);
    return () => clearInterval(t);
  }, [fetchAll]);

  const triggerAgent = async () => {
    setTriggerMsg("Running...");
    try {
      const r = await fetch(`${API}/agent/trigger`);
      const d = await r.json();
      setTriggerMsg(`✓ Incident #${d.incident_id}`);
      setTimeout(() => { setTriggerMsg(null); fetchAll(); }, 3000);
    } catch { setTriggerMsg("Error"); }
  };

  const resolveHitl = async (id, decision) => {
    await fetch(`${API}/hitl/${id}/resolve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision }),
    });
    addToast("info", "Decision Recorded", `Incident marked as: ${decision}`);
    fetchAll();
  };

  const handleManual = async () => {
    if (!form.title || !form.description) return setManualError("Title and description required.");
    setManualLoading(true); setManualError(null); setManualResult(null);
    try {
      const payload = Object.fromEntries(Object.entries(form).filter(([, v]) => v.trim()));
      const r = await fetch(`${API}/analyze`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      const data = await r.json();
      setManualResult(data);
      fetchAll();
      addToast(data.analysis?.severity || "info", "Manual Triage Complete", `${data.analysis?.severity} — ${data.action_taken?.slice(0, 60)}...`);
    } catch (e) { setManualError(e.message); }
    finally { setManualLoading(false); }
  };

  const toggle = (id) => setExpanded(p => ({ ...p, [id]: !p[id] }));
  const fmt    = (ts) => ts ? new Date(ts + "Z").toLocaleTimeString() : "--";
  const fmtDate= (ts) => ts ? new Date(ts + "Z").toLocaleString() : "--";

  return (
    <div style={S.app}>
      <style>{`
        @keyframes slideIn { from { transform: translateX(120%); opacity: 0; } to { transform: translateX(0); opacity: 1; } }
        @keyframes pulse  { 0%,100% { opacity:1; } 50% { opacity:0.4; } }
        input:focus,select:focus,textarea:focus { border-color:#00D4FF55!important; outline:none; }
        button:disabled { opacity:0.5; cursor:not-allowed; }
        ::-webkit-scrollbar{width:4px} ::-webkit-scrollbar-track{background:#0A0E1A} ::-webkit-scrollbar-thumb{background:#1E2D45;border-radius:2px}
      `}</style>

      {/* Toast notifications */}
      <ToastContainer toasts={toasts} onDismiss={dismissToast} />

      {/* Header */}
      <header style={S.header}>
        <div style={S.hLeft}>
          <Shield size={20} color="#00D4FF" />
          <span style={S.logo}>Alert<span style={{ color: "#00D4FF" }}>Pilot</span></span>
          <span style={S.tagline}>Autonomous SOC Agent</span>
        </div>
        <div style={S.hRight}>
          <div style={{ display:"flex", alignItems:"center", gap:6 }}>
            <div style={{ ...S.dot, background: agentStatus?.running ? "#00FF87" : "#FF3B3B", animation: agentStatus?.running ? "pulse 2s infinite" : "none" }} />
            <span style={S.sm}>{agentStatus?.running ? `Agent Live · ${agentStatus.alerts_processed} processed` : "Agent Offline"}</span>
          </div>
          <button onClick={triggerAgent} style={S.triggerBtn}>
            <Zap size={13} /> {triggerMsg || "Trigger Agent"}
          </button>
          <button onClick={fetchAll} style={S.iconBtn}><RefreshCw size={14} /></button>
        </div>
      </header>

      {/* Tabs */}
      <div style={S.tabs}>
        {TABS.map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ ...S.tabBtn, ...(tab === t ? S.tabActive : {}) }}>
            {t}
            {t === "HITL Queue" && hitl.length > 0 && <span style={S.badge}>{hitl.length}</span>}
          </button>
        ))}
      </div>

      <div style={S.content}>

        {/* ── DASHBOARD ── */}
        {tab === "Dashboard" && (
          <div style={S.dashGrid}>
            {[
              { label:"Total Incidents", value: stats?.total_incidents ?? "--", color:"#00D4FF" },
              { label:"Critical",        value: stats?.by_severity?.CRITICAL ?? 0, color:"#FF3B3B" },
              { label:"High",            value: stats?.by_severity?.HIGH ?? 0, color:"#FF6B35" },
              { label:"Pending Review",  value: stats?.pending_hitl ?? "--", color:"#FFD700" },
              { label:"Auto-Actioned",   value: stats?.actioned ?? "--", color:"#00FF87" },
              { label:"IPs Blocked",     value: stats?.blocked_ips?.length ?? 0, color:"#FF3B3B" },
            ].map(c => (
              <div key={c.label} style={S.statCard}>
                <div style={{ ...S.statVal, color: c.color }}>{c.value}</div>
                <div style={S.statLabel}>{c.label}</div>
              </div>
            ))}

            {stats?.blocked_ips?.length > 0 && (
              <div style={{ ...S.card, gridColumn:"1 / -1" }}>
                <div style={S.cardTitle}><Ban size={13} color="#FF3B3B" /> Auto-Blocked IPs</div>
                <div style={{ display:"flex", flexWrap:"wrap", gap:8, marginTop:8 }}>
                  {stats.blocked_ips.map(ip => (
                    <span key={ip} style={{ background:"#2A0A0A", border:"1px solid #FF3B3B40", color:"#FF8080", borderRadius:4, padding:"3px 10px", fontFamily:"monospace", fontSize:12 }}>{ip}</span>
                  ))}
                </div>
              </div>
            )}

            <div style={{ ...S.card, gridColumn:"1 / -1" }}>
              <div style={S.cardTitle}><Activity size={13} color="#00D4FF" /> Recent Incidents</div>
              {incidents.slice(0, 8).map(inc => (
                <div key={inc.id} style={S.incRow}>
                  <BADGE severity={inc.severity} />
                  <span style={{ flex:1, fontSize:13, color:"#B0C4D8" }}>{inc.title}</span>
                  {inc.source_ip && <span style={{ fontSize:11, color:"#3A5068", fontFamily:"monospace" }}>{inc.source_ip}</span>}
                  <span style={{ fontSize:11, color:"#3A5068", fontFamily:"monospace", marginLeft:10 }}>{fmt(inc.created_at)}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ── LIVE FEED ── */}
        {tab === "Live Feed" && (
          <div style={S.list}>
            {incidents.length === 0 && <div style={S.empty}>No incidents yet. Trigger the agent to begin.</div>}
            {incidents.map(inc => (
              <div key={inc.id} style={{ ...S.card, borderLeft:`3px solid ${(SEV[inc.severity]||SEV.INFO).color}` }}>
                <div style={S.incHeader}>
                  <BADGE severity={inc.severity} />
                  <span style={S.incTitle}>{inc.title}</span>
                  <span style={S.incTime}>{fmtDate(inc.created_at)}</span>
                  <button style={S.iconBtn} onClick={() => toggle(inc.id)}>
                    {expanded[inc.id] ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}
                  </button>
                </div>
                <div style={S.incMeta}>
                  {inc.source_ip && <span style={S.tag}>IP: {inc.source_ip}</span>}
                  <span style={S.tag}>{inc.alert_type}</span>
                  <span style={{ ...S.tag, color:"#00FF87" }}>#{inc.id}</span>
                  <span style={{ ...S.tag, color:"#6B8099" }}>{inc.status}</span>
                </div>
                {inc.action_taken && (
                  <div style={{ ...S.actionTaken, color: inc.action_taken.includes("blocked") ? "#FF8080" : "#FFD700" }}>
                    <Zap size={11} color={inc.action_taken.includes("blocked") ? "#FF3B3B" : "#FFD700"} />
                    {inc.action_taken}
                  </div>
                )}
                {expanded[inc.id] && (
                  <div style={S.expandBox}>
                    <div style={S.expandLabel}>SUMMARY</div>
                    <p style={{ fontSize:13, color:"#B0C4D8", margin:"4px 0 10px", lineHeight:1.6 }}>{inc.summary}</p>
                    <div style={S.expandLabel}>REASONING</div>
                    <p style={{ fontSize:12, color:"#8899AA", lineHeight:1.6, margin:"4px 0" }}>{inc.reasoning}</p>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {/* ── HITL QUEUE ── */}
        {tab === "HITL Queue" && (
          <div style={S.list}>
            {hitl.length === 0 && <div style={S.empty}>No items pending human review.</div>}
            {hitl.map(h => (
              <div key={h.id} style={{ ...S.card, borderLeft:`3px solid ${(SEV[h.severity]||SEV.INFO).color}` }}>
                <div style={S.incHeader}>
                  <BADGE severity={h.severity} />
                  <span style={S.incTitle}>{h.title}</span>
                  <span style={S.incTime}>{fmt(h.created_at)}</span>
                </div>
                {h.source_ip && <div style={{ fontSize:12, color:"#6B8099", margin:"4px 0", fontFamily:"monospace" }}>Source: {h.source_ip}</div>}
                <p style={{ fontSize:13, color:"#B0C4D8", margin:"6px 0" }}>{h.summary}</p>
                <div style={{ fontSize:12, color:"#FFD700", margin:"4px 0 10px", display:"flex", alignItems:"center", gap:5 }}>
                  <Info size={11}/> {h.reason}
                </div>
                <div style={S.hitlBtns}>
                  <button onClick={() => resolveHitl(h.id, "approve")} style={S.btnApprove}><CheckCircle size={13}/> Approve Action</button>
                  <button onClick={() => resolveHitl(h.id, "reject")}  style={S.btnReject}><XCircle size={13}/> Reject & Escalate</button>
                  <button onClick={() => resolveHitl(h.id, "monitor")} style={S.btnMonitor}><Eye size={13}/> Monitor Only</button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* ── AUDIT TRAIL ── */}
        {tab === "Audit Trail" && (
          <div style={S.list}>
            {audit.length === 0 && <div style={S.empty}>No audit events yet.</div>}
            <div style={S.auditTable}>
              {audit.map(a => (
                <div key={a.id} style={S.auditRow}>
                  <span style={{ ...S.auditType, color: auditColor(a.event_type) }}>{a.event_type}</span>
                  <span style={S.auditDesc}>{a.description}</span>
                  <span style={S.auditActor}>{a.actor}</span>
                  <span style={S.auditTime}>{fmt(a.timestamp)}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ── MANUAL TRIAGE ── */}
        {tab === "Manual Triage" && (
          <div style={{ display:"flex", gap:20, height:"100%" }}>
            <div style={{ ...S.panel, flex:1 }}>
              <div style={S.cardTitle}><Terminal size={13} color="#00D4FF"/> ALERT INPUT</div>
              {[
                { label:"Title *",         name:"title",          placeholder:"e.g. Suspicious SSH Brute Force" },
                { label:"Source IP",       name:"source_ip",      placeholder:"185.220.101.45" },
                { label:"Destination IP",  name:"destination_ip", placeholder:"10.0.0.5" },
                { label:"File Hash",       name:"file_hash",      placeholder:"Optional MD5/SHA256" },
              ].map(f => (
                <div key={f.name} style={{ marginBottom:12 }}>
                  <label style={S.label}>{f.label}</label>
                  <input name={f.name} value={form[f.name]} onChange={e => setForm({...form,[e.target.name]:e.target.value})}
                    placeholder={f.placeholder} style={S.input}/>
                </div>
              ))}
              <div style={{ marginBottom:12 }}>
                <label style={S.label}>Alert Type</label>
                <select name="alert_type" value={form.alert_type} onChange={e => setForm({...form,alert_type:e.target.value})} style={S.input}>
                  {["brute_force","intrusion","malware","phishing","data_exfiltration","ransomware","dos","other"].map(t =>
                    <option key={t} value={t}>{t.replace("_"," ").toUpperCase()}</option>)}
                </select>
              </div>
              <div style={{ marginBottom:12 }}>
                <label style={S.label}>Description *</label>
                <textarea name="description" value={form.description} onChange={e => setForm({...form,description:e.target.value})}
                  placeholder="Describe the alert..." style={{ ...S.input, height:80, resize:"vertical" }}/>
              </div>
              <div style={{ marginBottom:16 }}>
                <label style={S.label}>Raw Log</label>
                <textarea name="raw_log" value={form.raw_log} onChange={e => setForm({...form,raw_log:e.target.value})}
                  placeholder="Optional raw log entry..." style={{ ...S.input, height:60, fontFamily:"monospace", fontSize:11, resize:"vertical" }}/>
              </div>
              {manualError && <div style={S.error}><AlertTriangle size={13}/> {manualError}</div>}
              <button onClick={handleManual} disabled={manualLoading} style={S.btnPrimary}>
                {manualLoading ? "Analyzing..." : <><Zap size={13}/> Analyze & Action</>}
              </button>
            </div>

            <div style={{ ...S.panel, flex:1, overflowY:"auto" }}>
              <div style={S.cardTitle}><Activity size={13} color="#00D4FF"/> RESULT</div>
              {!manualResult && !manualLoading && <div style={S.empty}>Submit an alert to see results.</div>}
              {manualLoading && <div style={S.empty}>Scanning threat intelligence...</div>}
              {manualResult && (() => {
                const a = manualResult.analysis;
                const s = SEV[a?.severity] || SEV.INFO;
                return (
                  <div>
                    <div style={{ background:s.bg, border:`1px solid ${s.border}`, borderRadius:8, padding:16, marginBottom:14 }}>
                      <BADGE severity={a.severity}/>
                      <p style={{ margin:"8px 0 4px", fontSize:13, color:"#B0C4D8", lineHeight:1.6 }}>{a.summary}</p>
                      <p style={{ fontSize:12, color:"#6B8099" }}>{a.confidence}% confidence</p>
                    </div>
                    <div style={S.expandLabel}>ACTION TAKEN</div>
                    <p style={{ fontSize:13, color:"#FFD700", margin:"4px 0 12px" }}>{manualResult.action_taken}</p>
                    <div style={S.expandLabel}>REASONING</div>
                    <p style={{ fontSize:13, color:"#B0C4D8", lineHeight:1.6, margin:"4px 0 12px" }}>{a.reasoning}</p>
                    <div style={S.expandLabel}>REMEDIATION</div>
                    {a.remediation_steps?.map((step,i) => (
                      <div key={i} style={S.remStep}>
                        <span style={S.stepNum}>{i+1}</span>
                        <span style={{ fontSize:13 }}>{step.replace(/^Step \d+:\s*/i,"")}</span>
                      </div>
                    ))}
                    <div style={{ ...S.expandLabel, marginTop:12 }}>INCIDENT ID</div>
                    <span style={{ fontFamily:"monospace", color:"#00D4FF", fontSize:13 }}>#{manualResult.incident_id}</span>
                  </div>
                );
              })()}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

const auditColor = (type) => {
  if (type.includes("BLOCK"))   return "#FF3B3B";
  if (type.includes("CRITICAL"))return "#FF3B3B";
  if (type.includes("HITL"))    return "#FFD700";
  if (type.includes("ACTION"))  return "#00D4FF";
  if (type.includes("CREATED")) return "#00FF87";
  return "#6B8099";
};

const S = {
  app:       { minHeight:"100vh", background:"#0A0E1A", color:"#E8F4F8", fontFamily:"'Inter',sans-serif", display:"flex", flexDirection:"column" },
  header:    { display:"flex", justifyContent:"space-between", alignItems:"center", padding:"12px 24px", borderBottom:"1px solid #1E2D45", background:"#0D1220" },
  hLeft:     { display:"flex", alignItems:"center", gap:10 },
  logo:      { fontSize:18, fontWeight:700, letterSpacing:"-0.5px" },
  tagline:   { fontSize:11, color:"#3A5068", marginLeft:4, textTransform:"uppercase", letterSpacing:1 },
  hRight:    { display:"flex", alignItems:"center", gap:12 },
  dot:       { width:8, height:8, borderRadius:"50%" },
  sm:        { fontSize:12, color:"#6B8099" },
  triggerBtn:{ background:"#00D4FF", color:"#0A0E1A", border:"none", borderRadius:6, padding:"7px 14px", fontSize:12, fontWeight:700, cursor:"pointer", display:"flex", alignItems:"center", gap:6 },
  iconBtn:   { background:"transparent", border:"1px solid #1E2D45", borderRadius:6, padding:"6px 8px", color:"#6B8099", cursor:"pointer", display:"flex", alignItems:"center" },
  tabs:      { display:"flex", borderBottom:"1px solid #1E2D45", background:"#0D1220", padding:"0 24px" },
  tabBtn:    { background:"transparent", border:"none", borderBottom:"2px solid transparent", color:"#6B8099", padding:"12px 16px", fontSize:13, cursor:"pointer", display:"flex", alignItems:"center", gap:6 },
  tabActive: { color:"#00D4FF", borderBottomColor:"#00D4FF" },
  badge:     { background:"#FF3B3B", color:"#fff", borderRadius:10, padding:"1px 7px", fontSize:10, fontWeight:700 },
  content:   { flex:1, padding:20, overflowY:"auto" },
  dashGrid:  { display:"grid", gridTemplateColumns:"repeat(auto-fill, minmax(160px, 1fr))", gap:14 },
  statCard:  { background:"#0D1220", border:"1px solid #1E2D45", borderRadius:8, padding:16, textAlign:"center" },
  statVal:   { fontSize:32, fontWeight:700 },
  statLabel: { fontSize:11, color:"#6B8099", marginTop:4, textTransform:"uppercase", letterSpacing:1 },
  card:      { background:"#0D1220", border:"1px solid #1E2D45", borderRadius:8, padding:16, marginBottom:10 },
  cardTitle: { display:"flex", alignItems:"center", gap:7, fontSize:11, color:"#00D4FF", letterSpacing:2, textTransform:"uppercase", marginBottom:10 },
  list:      { display:"flex", flexDirection:"column" },
  incRow:    { display:"flex", alignItems:"center", gap:10, padding:"8px 0", borderBottom:"1px solid #0F1929" },
  incHeader: { display:"flex", alignItems:"center", gap:10, marginBottom:6 },
  incTitle:  { flex:1, fontSize:13, color:"#E8F4F8", fontWeight:500 },
  incTime:   { fontSize:11, color:"#3A5068", fontFamily:"monospace" },
  incMeta:   { display:"flex", gap:6, marginBottom:6 },
  tag:       { background:"#111827", border:"1px solid #1E2D45", borderRadius:4, padding:"2px 8px", fontSize:11, color:"#6B7EFF", fontFamily:"monospace" },
  actionTaken:{ fontSize:12, display:"flex", alignItems:"center", gap:5, marginTop:4 },
  expandBox: { marginTop:12, padding:12, background:"#060910", borderRadius:6 },
  expandLabel:{ fontSize:10, color:"#3A5068", letterSpacing:2, textTransform:"uppercase", marginBottom:2 },
  auditTable:{ background:"#0D1220", border:"1px solid #1E2D45", borderRadius:8, overflow:"hidden" },
  auditRow:  { display:"grid", gridTemplateColumns:"180px 1fr 80px 80px", gap:12, padding:"9px 14px", borderBottom:"1px solid #0F1929", alignItems:"center" },
  auditType: { fontSize:11, fontFamily:"monospace", fontWeight:600 },
  auditDesc: { fontSize:12, color:"#B0C4D8" },
  auditActor:{ fontSize:11, color:"#6B8099", textAlign:"center" },
  auditTime: { fontSize:11, color:"#3A5068", fontFamily:"monospace", textAlign:"right" },
  hitlBtns:  { display:"flex", gap:8, marginTop:10 },
  btnApprove:{ background:"#002A15", border:"1px solid #00FF8740", color:"#00FF87", borderRadius:6, padding:"7px 14px", fontSize:12, cursor:"pointer", display:"flex", alignItems:"center", gap:5 },
  btnReject: { background:"#2A0A0A", border:"1px solid #FF3B3B40", color:"#FF8080", borderRadius:6, padding:"7px 14px", fontSize:12, cursor:"pointer", display:"flex", alignItems:"center", gap:5 },
  btnMonitor:{ background:"#0A0F2A", border:"1px solid #6B7EFF40", color:"#6B7EFF", borderRadius:6, padding:"7px 14px", fontSize:12, cursor:"pointer", display:"flex", alignItems:"center", gap:5 },
  panel:     { background:"#0D1220", border:"1px solid #1E2D45", borderRadius:8, padding:20, display:"flex", flexDirection:"column" },
  label:     { fontSize:11, color:"#6B8099", textTransform:"uppercase", letterSpacing:0.8, marginBottom:5, display:"block" },
  input:     { background:"#111827", border:"1px solid #1E2D45", borderRadius:6, padding:"9px 12px", color:"#E8F4F8", fontSize:13, width:"100%", boxSizing:"border-box" },
  error:     { background:"#2A0A0A", border:"1px solid #FF3B3B40", borderRadius:6, padding:"9px 12px", color:"#FF8080", fontSize:12, display:"flex", alignItems:"center", gap:7, marginBottom:10 },
  btnPrimary:{ background:"#00D4FF", color:"#0A0E1A", border:"none", borderRadius:6, padding:11, fontWeight:700, fontSize:13, cursor:"pointer", display:"flex", alignItems:"center", justifyContent:"center", gap:7, width:"100%" },
  empty:     { color:"#3A5068", textAlign:"center", padding:40, fontSize:13 },
  remStep:   { display:"flex", gap:10, alignItems:"flex-start", padding:"7px 0", borderBottom:"1px solid #0F1929", color:"#B0C4D8" },
  stepNum:   { minWidth:22, height:22, borderRadius:"50%", background:"#1E2D45", color:"#00D4FF", fontSize:11, fontWeight:700, display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0 },
};
