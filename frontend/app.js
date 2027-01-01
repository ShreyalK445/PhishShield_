const API = 'http://127.0.0.1:8000';
const $ = (s) => document.querySelector(s);
const esc = (x) => String(x ?? '—').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pct = (x) => (Number(x || 0) * 100).toFixed(1) + '%';
const pretty = (x) => JSON.stringify(x, null, 2);

let page = 'dashboard';
let authToken = localStorage.getItem('fz_token') || '';
let currentUser = JSON.parse(localStorage.getItem('fz_user') || 'null');
let lastResult = null;
let lastBatch = null;
let selectedIncidentId = null;
let anomalyFilter = { only: false, q: '' };
let camStream = null;
let toastTimer;

const PAGE_TITLES = {
  dashboard: 'Security Overview',
  analytics: 'Security Analytics',
  ingest: 'Threat Detection',
  email: 'Email Analysis',
  qr: 'QR Threat Analysis',
  url: 'URL Investigation',
  anomalies: 'Auth Anomalies',
  incidents: 'Incidents & Alerts',
  cases: 'SOC Case Management',
  graph: 'Attack Graph',
  soar: 'SOAR Automation',
  ti: 'Threat Intelligence',
  evidence: 'Digital Forensics Vault',
  lists: 'IOC Management',
  metrics: 'Model Performance',
  users: 'Analyst Management',
  audit: 'Audit Logs',
  settings: 'Settings & Plugins',
};

function headers(extra = {}) {
  const h = { ...extra };
  if (authToken) h.Authorization = 'Bearer ' + authToken;
  return h;
}

async function api(path, opt = {}) {
  const res = await fetch(API + path, { ...opt, headers: headers(opt.headers || {}) });
  const text = await res.text();
  if (!res.ok) {
    let msg = text;
    try { msg = JSON.parse(text).detail || text; } catch {}
    throw Error(`${res.status}: ${msg}`);
  }
  try { return JSON.parse(text); } catch { return text; }
}

function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3600);
}

function pill(label, tone = '') {
  const t = tone || String(label || 'low').toLowerCase();
  return `<span class="pill ${esc(t)}">${esc(label || 'LOW')}</span>`;
}

function kpi(val, lbl, sub, color = 'var(--blue)') {
  return `<div class="card"><div class="kpi-val" style="color:${color}">${esc(val)}</div><div class="kpi-lbl">${esc(lbl)}</div><div class="kpi-sub">${esc(sub)}</div></div>`;
}

function head(title, sub, actions = '') {
  return `<div class="page-head"><div><h1>${esc(title)}</h1><p>${esc(sub)}</p></div><div class="actions" style="margin:0">${actions}</div></div>`;
}

function card(title, body, extra = '') {
  return `<section class="card"><h3><span>${title}</span>${extra}</h3>${body}</section>`;
}

function download(name, data, type) {
  const u = URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement('a');
  a.href = u; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(u), 1000);
}

function stopCamera() {
  if (camStream) { camStream.getTracks().forEach((t) => t.stop()); camStream = null; }
}

function updateUserUI() {
  if (currentUser) {
    $('#userName').textContent = currentUser.full_name || currentUser.username;
    $('#userRole').textContent = (currentUser.role || 'viewer').toUpperCase();
    $('#userAvatar').textContent = (currentUser.username || '?')[0].toUpperCase();
  } else {
    $('#userName').textContent = 'Sign In';
    $('#userRole').textContent = 'GUEST';
    $('#userAvatar').textContent = '?';
  }
}

function nav(p) {
  stopCamera();
  page = p;
  document.querySelectorAll('.nav').forEach((b) => b.classList.toggle('active', b.dataset.page === p));
  $('#pageTitle').textContent = PAGE_TITLES[p] || p;
  $('#crumb').textContent = (PAGE_TITLES[p] || p).toUpperCase();
  if (window.innerWidth <= 820) $('#sidebar').classList.add('collapsed');
  render();
}

$('#nav').onclick = (e) => { const b = e.target.closest('[data-page]'); if (b) nav(b.dataset.page); };
$('#collapseBtn').onclick = () => $('#sidebar').classList.toggle('collapsed');

let theme = localStorage.getItem('fz-theme') || 'dark';
function applyTheme() {
  document.body.classList.toggle('light', theme === 'light');
  $('#themeToggle').textContent = theme === 'dark' ? '☼' : '☾';
  localStorage.setItem('fz-theme', theme);
}
$('#themeToggle').onclick = () => { theme = theme === 'dark' ? 'light' : 'dark'; applyTheme(); };
applyTheme();

$('#runDemo').onclick = async () => {
  try {
    const r = await api('/api/demo/run', { method: 'POST' });
    lastResult = r;
    selectedIncidentId = r.incident?.id || null;
    toast(`FZ-1 demo completed in ${r.total_latency_ms ?? '—'} ms`);
    refreshNotifications();
    nav('incidents');
  } catch (e) { toast('Demo failed: ' + e.message); }
};

/* ---------- Auth Modal ---------- */
function openAuthModal() {
  $('#authModal').classList.remove('hidden');
  if (currentUser) {
    $('#authBody').innerHTML = `
      <div class="item-box"><b>${esc(currentUser.full_name || currentUser.username)}</b> ${pill(currentUser.role, 'teal')}<div class="muted mono">${esc(currentUser.email)}</div></div>
      <div class="actions"><button class="btn danger full" id="logoutBtn">Sign Out</button></div>`;
    $('#logoutBtn').onclick = async () => {
      try { await api('/api/v3/auth/logout', { method: 'POST' }); } catch {}
      authToken = ''; currentUser = null;
      localStorage.removeItem('fz_token'); localStorage.removeItem('fz_user');
      updateUserUI(); $('#authModal').classList.add('hidden');
      toast('Signed out'); render();
    };
  } else {
    $('#authBody').innerHTML = `
      <p class="muted" style="margin-top:0">Sign in to access RBAC-protected actions (User Admin, SOAR Live Approval, Audit Trails).</p>
      <div class="field"><label>USERNAME</label><input class="control" id="loginUser" value="admin" /></div>
      <div class="field"><label>PASSWORD</label><input class="control" id="loginPass" type="password" value="Admin@FWZero3!" /></div>
      <div class="actions"><button class="btn primary full" id="loginSubmit">Sign In</button></div>
      <div class="muted mono" style="margin-top:12px">Seeded roles: admin · analyst · manager · viewer</div>`;
    $('#loginSubmit').onclick = async () => {
      try {
        const res = await api('/api/v3/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: $('#loginUser').value, password: $('#loginPass').value }),
        });
        authToken = res.access_token; currentUser = res.user;
        localStorage.setItem('fz_token', authToken); localStorage.setItem('fz_user', JSON.stringify(currentUser));
        updateUserUI(); $('#authModal').classList.add('hidden');
        toast(`Signed in as ${currentUser.username} (${currentUser.role})`);
        render();
      } catch (e) { toast('Login failed: ' + e.message); }
    };
  }
}
$('#userBtn').onclick = openAuthModal;
$('#closeAuth').onclick = () => $('#authModal').classList.add('hidden');

/* ---------- Global Search ---------- */
let searchTimer;
$('#globalSearch').oninput = (e) => {
  const q = e.target.value.trim();
  clearTimeout(searchTimer);
  if (!q) { $('#searchResults').classList.add('hidden'); return; }
  searchTimer = setTimeout(async () => {
    try {
      const r = await api('/api/v3/search?q=' + encodeURIComponent(q));
      const rows = [
        ...r.incidents.map((x) => `<div class="item-box clickable" data-jump="incidents" data-inc="${x.id}">${pill(x.severity)} <b>${esc(x.code)}</b> — ${esc(x.title)}</div>`),
        ...r.cases.map((x) => `<div class="item-box clickable" data-jump="cases">${pill(x.status, 'blue')} <b>${esc(x.code)}</b> — ${esc(x.title)}</div>`),
        ...r.threat_intel.map((x) => `<div class="item-box clickable" data-jump="ti">${pill(x.reputation, x.reputation === 'malicious' ? 'red' : 'amber')} <span class="mono">${esc(x.value)}</span></div>`),
        ...r.evidence.map((x) => `<div class="item-box clickable" data-jump="evidence">${pill('VAULT', 'teal')} <b>${esc(x.code)}</b> — ${esc(x.title)}</div>`),
      ];
      $('#searchResults').innerHTML = rows.join('') || '<div class="muted" style="padding:8px">No matching records.</div>';
      $('#searchResults').classList.remove('hidden');
      $('#searchResults').querySelectorAll('[data-jump]').forEach((el) => el.onclick = () => {
        if (el.dataset.inc) selectedIncidentId = Number(el.dataset.inc);
        $('#searchResults').classList.add('hidden');
        nav(el.dataset.jump);
      });
    } catch {}
  }, 220);
};
document.addEventListener('click', (e) => {
  if (!e.target.closest('.search-wrap')) $('#searchResults').classList.add('hidden');
  if (!e.target.closest('#notifBtn') && !e.target.closest('#notifPanel')) $('#notifPanel').classList.add('hidden');
});

/* ---------- Notifications ---------- */
async function refreshNotifications() {
  try {
    const r = await api('/api/v3/notifications');
    const b = $('#notifBadge');
    if (r.unread_count > 0) { b.textContent = r.unread_count; b.classList.remove('hidden'); }
    else b.classList.add('hidden');
    window._notifs = r.items || [];
  } catch {}
}
$('#notifBtn').onclick = async () => {
  const p = $('#notifPanel');
  if (!p.classList.contains('hidden')) { p.classList.add('hidden'); return; }
  await refreshNotifications();
  const list = (window._notifs || []).map((n) =>
    `<div class="item-box clickable" style="opacity:${n.is_read ? 0.65 : 1}" data-nid="${n.id}" data-link="${esc(n.link_page)}">${pill(n.severity)} <b>${esc(n.title)}</b><div class="muted">${esc(n.body)}</div><div class="muted mono">${esc(n.created_at)}</div></div>`
  ).join('') || '<div class="muted">No notifications.</div>';
  p.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><b>Notifications</b><button class="btn sm" id="readAllBtn">Mark all read</button></div>${list}`;
  p.classList.remove('hidden');
  if ($('#readAllBtn')) $('#readAllBtn').onclick = async () => { await api('/api/v3/notifications/read-all', { method: 'POST' }); refreshNotifications(); p.classList.add('hidden'); };
  p.querySelectorAll('[data-nid]').forEach((el) => el.onclick = async () => {
    await api(`/api/v3/notifications/${el.dataset.nid}/read`, { method: 'POST' });
    refreshNotifications(); p.classList.add('hidden'); nav(el.dataset.link || 'dashboard');
  });
};

/* ---------- Pages ---------- */
async function render() {
  const c = $('#content');
  c.innerHTML = '<div class="loading">Loading telemetry…</div>';
  try {
    const views = { dashboard, analytics, ingest, email, qr, url, anomalies, incidents, cases, graph, soar, ti, evidence, lists, metrics, users, audit, settings };
    c.innerHTML = await views[page]();
    bind();
  } catch (e) {
    c.innerHTML = card('Unable to load module', `<p class="muted">${esc(e.message)}</p><button class="btn primary" onclick="render()">Retry</button>`);
  }
}

async function dashboard() {
  const [d, a, inc] = await Promise.all([api('/api/dashboard/summary'), api('/api/v3/analytics/overview'), api('/api/incidents')]);
  $('#incCount').textContent = inc.length;
  const models = (d.active_models || []).map((m) => `<div class="item-box"><b>${esc(m.name)}</b> ${pill(m.ready ? 'READY' : 'OFFLINE', m.ready ? 'green' : 'red')}<div class="muted mono">${esc(m.runtime)}</div></div>`).join('');
  const recentInc = inc.slice(0, 6).map((i) => `<tr class="clickable" data-open-inc="${i.id}"><td class="mono">${esc(i.incident_code)}</td><td>${esc(i.title)}</td><td>${pill(i.severity)}</td><td>${pill(i.status, i.status === 'CONTAINED' ? 'green' : 'blue')}</td><td>${pct(i.risk_score)}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">No incidents yet. Run the FZ-1 Demo.</td></tr>';
  const maxTrend = Math.max(1, ...(a.daily_trend || []).map((x) => x.scanned));
  const trendBars = (a.daily_trend || []).map((x) => `<div class="bar-row"><span class="mono">${esc(x.date)}</span><div class="bar"><i style="width:${(x.scanned / maxTrend) * 100}%"></i></div><span class="mono">${x.threats}/${x.scanned}</span></div>`).join('') || '<p class="muted">No historical scan timestamps yet.</p>';

  return head('Security Operations Overview', 'Real-time threat monitoring, model health, and unified incident posture.', `${pill('POSTURE ' + a.security_posture_score + '/100', a.security_posture_score >= 70 ? 'green' : 'amber')}${pill('INERT MODE', 'teal')}`) +
    `<div class="grid kpis">
      ${kpi(a.totals.events_analyzed, 'Total Events Analyzed', `${a.totals.messages} messages · ${d.qrs_decoded} QR`, 'var(--blue)')}
      ${kpi(a.totals.threats_detected, 'Threats Detected', `${a.totals.log_anomalies} auth anomalies`, 'var(--amber)')}
      ${kpi(a.totals.open_incidents, 'Open Incidents', `${a.totals.active_cases} active cases`, 'var(--red)')}
      ${kpi(a.totals.critical_alerts, 'Critical Alerts', `${a.totals.evidence_items} vault artifacts`, 'var(--teal)')}
    </div>` +
    `<div class="grid two">
      ${card('Recent Incidents', `<div class="table-wrap"><table><thead><tr><th>CODE</th><th>TITLE</th><th>SEVERITY</th><th>STATUS</th><th>RISK</th></tr></thead><tbody>${recentInc}</tbody></table></div>`, `<button class="btn sm" onclick="nav('incidents')">View All</button>`)}
      ${card('Real Scan & Threat Trend (DB)', trendBars)}
    </div>` +
    `<div class="grid two">
      ${card('Active ML Detection Models', models)}
      ${card('Platform Telemetry', `<div class="bar-row"><span>Threat Intel IOCs</span><div class="bar"><i style="width:${Math.min(100, a.totals.ti_indicators * 5)}%"></i></div><span class="mono">${a.totals.ti_indicators}</span></div><div class="bar-row"><span>IOC Block/Allow</span><div class="bar"><i style="width:${Math.min(100, a.totals.ioc_rules * 10)}%"></i></div><span class="mono">${a.totals.ioc_rules}</span></div><div class="bar-row"><span>SOAR Executions</span><div class="bar"><i style="width:${Math.min(100, a.totals.soar_runs * 10)}%"></i></div><span class="mono">${a.totals.soar_runs}</span></div><div class="bar-row"><span>Avg Latency</span><div class="bar"><i style="width:${Math.min(100, d.avg_latency_ms || 0)}%"></i></div><span class="mono">${Number(d.avg_latency_ms || 0).toFixed(1)} ms</span></div>`)}
    </div>`;
}

async function analytics() {
  const a = await api('/api/v3/analytics/overview');
  const sevEntries = Object.entries(a.incident_severity_distribution || {});
  const maxSev = Math.max(1, ...sevEntries.map(([, v]) => v));
  return head('Security Analytics', '100% database-backed posture score, distributions, and analyst workload.', pill('REAL DB DATA ONLY', 'green')) +
    `<div class="grid kpis">
      ${kpi(a.security_posture_score + '%', 'Security Posture Score', 'Computed from live risk state', a.security_posture_score >= 70 ? 'var(--green)' : 'var(--amber)')}
      ${kpi(a.totals.urls_analyzed, 'URLs Analyzed', 'Strictly offline', 'var(--blue)')}
      ${kpi(a.totals.evidence_items, 'Forensic Artifacts', 'SHA-256 verified vault', 'var(--teal)')}
      ${kpi(a.totals.soar_runs, 'SOAR Playbook Runs', 'Simulation & live', 'var(--blue)')}
    </div>` +
    `<div class="grid two">
      ${card('Incident Severity Distribution', sevEntries.map(([k, v]) => `<div class="bar-row">${pill(k)}<div class="bar"><i style="width:${(v / maxSev) * 100}%"></i></div><span class="mono">${v}</span></div>`).join('') || '<p class="muted">No incidents recorded.</p>')}
      ${card('Top Targeted Entities', (a.top_targeted_entities || []).map((e) => `<div class="bar-row"><span class="mono">${esc(e.entity)}</span><div class="bar"><i style="width:${Math.min(100, e.incidents * 25)}%"></i></div><span class="mono">${e.incidents}</span></div>`).join('') || '<p class="muted">No entity incidents yet.</p>')}
    </div>` +
    card('Analyst Case Workload', (a.analyst_workload || []).map((w) => `<div class="bar-row"><span>${esc(w.assignee)}</span><div class="bar"><i style="width:${Math.min(100, w.cases * 25)}%"></i></div><span class="mono">${w.cases} cases</span></div>`).join('') || '<p class="muted">No cases assigned yet.</p>');
}

function ingest() {
  const batchHtml = lastBatch ? card(`Batch Results (${lastBatch.phishing_count}/${lastBatch.total} threats · ${lastBatch.total_latency_ms} ms)`,
    `<div class="table-wrap"><table><thead><tr><th>SOURCE</th><th>TYPE</th><th>SUMMARY</th><th>PROB</th><th>SEVERITY</th></tr></thead><tbody>${lastBatch.items.map((x) => `<tr><td class="mono">${esc(x.source)}</td><td>${esc(x.type)}</td><td>${esc(x.subject || x.payload)}</td><td>${pct(x.probability)}</td><td>${pill(x.severity)}</td></tr>`).join('')}</tbody></table></div>`) : '';
  return head('Threat Detection', 'Unified offline ingestion for emails, QR images, auth logs, and batch CSVs.') +
    `<div class="grid four">
      <label class="upload">✉<b>Email (.eml / .txt)</b><small>Headers, URLs & embedded QR<input hidden id="emailFile" type="file" accept=".eml,.txt"></small></label>
      <label class="upload">▣<b>QR Image</b><small>Upload or press Ctrl+V<input hidden id="qrFile" type="file" accept="image/*"></small></label>
      <label class="upload">⌁<b>Auth Logs</b><small>CSV or JSON<input hidden id="logFile" type="file" accept=".csv,.json"></small></label>
      <label class="upload">▤<b>Batch CSV / Files</b><small>Multi-file bulk scan<input hidden id="batchFiles" type="file" multiple accept=".csv,.eml,.txt,image/*"></small></label>
    </div>` +
    `<div class="actions" style="margin-bottom:14px"><button class="btn" id="openCam">📷 Webcam QR Scanner</button></div>
    <div id="camBox" class="cam-box hidden"><video id="camVideo" autoplay playsinline></video><canvas id="camCanvas" hidden></canvas><div class="actions"><button class="btn primary" id="captureQr">Capture & Decode</button><button class="btn" id="closeCam">Close</button></div></div>` +
    batchHtml +
    card('Quick Text / Message Analysis', `<div class="grid two"><div class="field"><label>SUBJECT</label><input class="control" id="subjIn" value="Urgent Security Alert"></div><div class="field"><label>RECIPIENT</label><input class="control" id="recIn" value="analyst@corp.local"></div></div><div class="field"><label>MESSAGE BODY</label><textarea class="control" id="msgIn" placeholder="Paste suspicious SMS, email text, or URL…"></textarea></div><div class="actions"><button class="btn primary" id="scanBtn">Analyze Message</button><button class="btn" id="sampleBtn">Load Sample</button></div>`);
}

async function email() {
  const msgs = await api('/api/ingest/messages');
  const rows = msgs.map((m) => `<tr><td class="mono">msg:${m.id}</td><td>${esc(m.subject)}</td><td>${esc(m.sender)}</td><td>${esc(m.recipient)}</td><td>${pill(m.language_hint, 'blue')}</td><td>${pct(m.overall_probability)}</td><td>${pill(m.severity)}</td></tr>`).join('') || '<tr><td colspan="7" class="empty">No emails analyzed yet.</td></tr>';
  const r = lastResult || {};
  const ha = r.header_analysis || {};
  const authCard = Object.keys(ha).length ? card('Latest Email Header & Spoofing Check', `<div class="actions" style="margin:0 0 8px">${['spf', 'dkim', 'dmarc'].map((k) => pill(`${k.toUpperCase()}: ${ha[k] || 'unknown'}`, ha[k] === 'pass' ? 'green' : ha[k] === 'fail' ? 'red' : 'amber')).join('')}${ha.reply_to_mismatch ? pill('REPLY-TO MISMATCH', 'red') : ''}${ha.display_name_spoof ? pill('DISPLAY SPOOF', 'red') : ''}</div><div class="muted">From: <span class="mono">${esc(ha.from_domain)}</span> · Spoofing Risk: ${pct(ha.spoofing_risk_score)}</div>`) : '';
  return head('Email Analysis', 'MIME parsing, SPF/DKIM/DMARC inspection, NLP scoring, and multilingual detection.') + authCard + card(`Analyzed Messages (${msgs.length})`, `<div class="table-wrap"><table><thead><tr><th>ID</th><th>SUBJECT</th><th>SENDER</th><th>RECIPIENT</th><th>LANG</th><th>RISK</th><th>SEVERITY</th></tr></thead><tbody>${rows}</tbody></table></div>`);
}

async function qr() {
  const msgs = await api('/api/ingest/messages');
  const scans = msgs.flatMap((m) => (m.qr_scans || []).map((q) => ({ ...q, msg: m.subject })));
  return head('QR Threat Analysis', 'Offline OpenCV/pyzbar QR decoding with inert payload classification.') +
    card('Upload / Capture QR Code', `<label class="upload">▣<b>Upload QR Image (PNG / JPG / WEBP)</b><small>Strictly offline decode · Ctrl+V paste supported globally<input hidden id="qrFile" type="file" accept="image/*"></small></label>`) +
    card(`Decoded QR Artifacts (${scans.length})`, `<div class="table-wrap"><table><thead><tr><th>PAYLOAD (DEFANGED)</th><th>DECODER</th><th>CONFIDENCE</th><th>SOURCE MSG</th></tr></thead><tbody>${scans.map((s) => `<tr><td class="mono">${esc(s.defanged_payload)}</td><td>${pill(s.decoder, 'teal')}</td><td>${pct(s.confidence)}</td><td>${esc(s.msg)}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">No QR codes decoded yet. Run demo or upload an image.</td></tr>'}</tbody></table></div>`);
}

function url() {
  return head('URL Investigation', 'Offline structural analysis, TI enrichment, and counterfactual AI explanation.') +
    card('Investigate Suspicious URL (Inert)', `<div class="field"><label>URL / DOMAIN / IP / HASH</label><input class="control mono" id="urlInvIn" value="http://paypa1.com/secure/kyc-login.tk" /></div><div class="actions"><button class="btn primary" id="urlClassifyBtn">Classify (3 Models)</button><button class="btn teal" id="urlEnrichBtn">Enrich (Offline TI)</button><button class="btn" id="urlExplainBtn">✦ Counterfactual Explain</button></div><div id="urlOut" style="margin-top:12px"></div>`);
}

async function anomalies() {
  const a = await api('/api/logs?limit=200');
  const q = anomalyFilter.q.trim().toLowerCase();
  const rows = a.filter((x) => (!anomalyFilter.only || x.is_anomaly) && (!q || `${x.user} ${x.src_ip} ${x.city} ${x.country}`.toLowerCase().includes(q)));
  return head('Authentication Anomalies', 'Isolation Forest & impossible-travel geo-velocity detection.', `<input class="control" id="anomQ" style="width:200px" placeholder="Filter user, IP, city…" value="${esc(anomalyFilter.q)}"><button class="btn ${anomalyFilter.only ? 'primary' : ''}" id="anomOnlyBtn">${anomalyFilter.only ? 'Anomalies Only ✓' : 'Anomalies Only'}</button>`) +
    card(`Events (${rows.length})`, `<div class="table-wrap"><table><thead><tr><th>STATUS</th><th>TIMESTAMP</th><th>USER</th><th>LOCATION / IP</th><th>GEO-VELOCITY</th><th>DEVICE</th><th>SCORE</th><th>REASONS</th></tr></thead><tbody>${rows.map((x) => {
      const tv = x.travel_info || {};
      const geo = tv.impossible_travel ? pill(`${tv.prev_city} → ${x.city} (${tv.speed_kmh} km/h)`, 'red') : (tv.distance_km ? `${tv.distance_km} km` : '—');
      return `<tr><td>${x.is_anomaly ? pill(x.severity) : pill('NORMAL', 'green')}</td><td class="mono">${esc(x.timestamp)}</td><td>${esc(x.user)}</td><td>${esc([x.city, x.country, x.src_ip].filter(Boolean).join(' · '))}</td><td>${geo}</td><td>${esc(x.device)}</td><td>${pct(x.anomaly_score)}</td><td>${esc((x.reasons || []).join('; '))}</td></tr>`;
    }).join('') || '<tr><td colspan="8" class="empty">No matching auth events.</td></tr>'}</tbody></table></div>`);
}

async function incidents() {
  const [incs, alertRes] = await Promise.all([api('/api/incidents'), api('/api/v3/alerts')]);
  $('#incCount').textContent = incs.length;
  if (!incs.length) return head('Incidents & Alerts', 'Correlated incidents and deduplicated alert queue.') + card('No incidents yet', 'Run the FZ-1 Demo to generate a correlated incident.');
  const i = incs.find((x) => x.id === selectedIncidentId) || incs[0];
  selectedIncidentId = i.id;
  window.currentIncident = i;
  const [notes, pb, blast] = await Promise.all([
    api(`/api/incidents/${i.id}/notes`),
    api(`/api/incidents/${i.id}/playbook`),
    api(`/api/incidents/${i.id}/blast-radius`),
  ]);

  return head('Incidents & Alerts', 'Lifecycle workflow, blast radius, playbooks, and multi-format export.',
    `<button class="btn" id="expJson">JSON</button><button class="btn" id="expMd">Markdown</button><button class="btn" id="expStix">STIX 2.1</button><button class="btn primary" id="expHtml">HTML Report</button>`) +
    `<div class="grid two">
      ${card(`Incidents (${incs.length})`, incs.map((x) => `<div class="item-box clickable ${x.id === i.id ? 'active' : ''}" data-sel-inc="${x.id}"><div style="display:flex;justify-content:space-between"><b>${esc(x.incident_code)}</b>${pill(x.severity)}</div><div class="muted">${esc(x.title)} · ${esc(x.entity)} · ${pill(x.status, 'blue')}</div></div>`).join(''))}
      ${card(`Selected: ${esc(i.incident_code)}`, `<div class="hero-score"><div><h3 style="margin:0">${esc(i.title)}</h3><div class="muted">${esc(i.entity)} · Blast Radius: <b>${blast.blast_radius_score}/100</b></div></div><div class="big-score">${pct(i.risk_score)}</div></div><div class="actions">${['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE'].map((s) => `<button class="btn sm ${i.status === s ? 'primary' : ''}" data-inc-st="${s}">${s}</button>`).join('')}</div><div class="actions"><button class="btn danger sm" id="soarQuickContain">⚡ Auto-Contain Campaign</button><button class="btn teal sm" id="createCaseFromInc">▤ Open SOC Case</button><button class="btn sm" onclick="nav('graph')">☍ View Attack Graph</button></div><div class="code-box" style="margin-top:10px">${esc(pb.siem_query)}</div>`)}
    </div>` +
    `<div class="grid two">
      ${card('Analyst Notes & Audit Trail', `<div class="field"><textarea class="control" id="incNoteTxt" style="min-height:65px" placeholder="Add investigation note…"></textarea></div><button class="btn primary sm" id="saveIncNote">Save Note</button><div style="margin-top:10px">${notes.map((n) => `<div class="item-box"><b>${esc(n.author)}</b> <span class="muted mono">${esc(n.created_at)}</span><div class="muted">${esc(n.note)}</div></div>`).join('') || '<p class="muted">No notes yet.</p>'}</div>`)}
      ${card(`Deduplicated Alerts (${alertRes.total})`, `<div class="actions" style="margin:0 0 8px"><button class="btn sm" id="dedupBtn">Deduplicate Queue</button></div><div class="table-wrap"><table><thead><tr><th>TYPE</th><th>ENTITY</th><th>SEV</th><th>COUNT</th><th>STATUS</th></tr></thead><tbody>${(alertRes.items || []).slice(0, 10).map((a) => `<tr><td>${esc(a.alert_type)}</td><td class="mono">${esc(a.entity)}</td><td>${pill(a.severity)}</td><td>${a.occurrence_count}x</td><td>${pill(a.status, 'blue')}</td></tr>`).join('')}</tbody></table></div>`)}
    </div>`;
}

async function cases() {
  const list = await api('/api/v3/cases');
  return head('SOC Case Management', 'Track analyst ownership, SLA deadlines, escalations, and case resolution.') +
    card('Create Investigation Case', `<div class="grid four"><input class="control" id="cTitle" placeholder="Case title"><select class="control" id="cPrio"><option>CRITICAL</option><option selected>HIGH</option><option>MEDIUM</option><option>LOW</option></select><input class="control" id="cAssign" value="analyst" placeholder="Assignee"><button class="btn primary" id="createCaseBtn">Create Case</button></div>`) +
    card(`Cases (${list.length})`, `<div class="table-wrap"><table><thead><tr><th>CODE</th><th>TITLE</th><th>ASSIGNEE</th><th>PRIORITY</th><th>STATUS</th><th>SLA DUE</th><th>ACTION</th></tr></thead><tbody>${list.map((c) => `<tr><td class="mono">${esc(c.case_code)}</td><td>${esc(c.title)}</td><td>${esc(c.assignee)}</td><td>${pill(c.priority)}</td><td>${pill(c.status, c.sla_overdue ? 'red' : 'blue')}</td><td class="mono">${esc(c.sla_due_at)} ${c.sla_overdue ? pill('OVERDUE', 'red') : ''}</td><td><button class="btn sm" data-case-close="${c.id}">Close</button></td></tr>`).join('') || '<tr><td colspan="7" class="empty">No cases created yet.</td></tr>'}</tbody></table></div>`);
}

function renderKillchainSvg(graph) {
  const nodes = graph.nodes || [], edges = graph.edges || [];
  if (!nodes.length) return '<p class="muted">No relationships found.</p>';
  const cols = { sender: 0, message: 1, qr: 2, url: 2, entity: 3, anomaly: 4, incident: 5 };
  const counts = {}, pos = {};
  nodes.forEach((n) => { const c = cols[n.kind] ?? 2; const r = counts[c] || 0; counts[c] = r + 1; pos[n.id] = { x: 24 + c * 175, y: 24 + r * 78 }; });
  const h = Math.max(160, Math.max(1, ...Object.values(counts)) * 82 + 24);
  const col = { CRITICAL: '#EF4444', HIGH: '#F59E0B', MEDIUM: '#3B82F6', LOW: '#10B981' };
  window._kcNodes = Object.fromEntries(nodes.map((n) => [n.id, n]));
  return `<div class="graph-wrap"><svg viewBox="0 0 1080 ${h}" width="100%" style="min-width:860px;height:auto"><defs><marker id="arr" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#3B82F6"/></marker></defs>${edges.map((e) => { const a = pos[e.source], b = pos[e.target]; if (!a || !b) return ''; return `<line x1="${a.x + 138}" y1="${a.y + 24}" x2="${b.x}" y2="${b.y + 24}" stroke="#334155" stroke-width="2" marker-end="url(#arr)"/><text x="${(a.x + 138 + b.x) / 2}" y="${(a.y + b.y) / 2 + 18}" fill="#94A3B8" font-size="9" text-anchor="middle" font-family="JetBrains Mono">${esc(e.label)}</text>`; }).join('')}${nodes.map((n) => { const p = pos[n.id]; const s = col[n.severity] || '#3B82F6'; return `<g class="kc-node" data-kc="${esc(n.id)}"><rect x="${p.x}" y="${p.y}" width="138" height="48" rx="8" fill="#172235" stroke="${s}" stroke-width="1.6"/><text x="${p.x + 10}" y="${p.y + 18}" fill="${s}" font-size="9" font-family="JetBrains Mono">${esc(n.kind.toUpperCase())}</text><text x="${p.x + 10}" y="${p.y + 35}" fill="#E5EDF7" font-size="11" font-weight="600">${esc(n.label.slice(0, 17))}</text></g>`; }).join('')}</svg></div><div id="kcOut" class="item-box muted" style="margin-top:10px">Click any node above to inspect its forensic metadata.</div>`;
}

async function graph() {
  const incs = await api('/api/incidents');
  if (!incs.length) return head('Attack Graph', 'Interactive relationship mapping across entities, indicators, and incidents.') + card('No incidents', 'Run the FZ-1 Demo to populate the Attack Graph.');
  const inc = incs.find((x) => x.id === selectedIncidentId) || incs[0];
  selectedIncidentId = inc.id;
  const g = await api(`/api/incidents/${inc.id}/graph`);
  return head('Attack Graph', 'Click nodes to inspect senders, messages, QR payloads, URLs, users, and anomalies.', `<select class="control" id="graphIncSel" style="width:240px">${incs.map((x) => `<option value="${x.id}" ${x.id === inc.id ? 'selected' : ''}>${esc(x.incident_code)} · ${esc(x.entity)}</option>`).join('')}</select>`) +
    card(`Kill-Chain Graph — ${esc(inc.incident_code)}`, renderKillchainSvg(g));
}

async function soar() {
  const [pbs, runs] = await Promise.all([api('/api/v3/soar/playbooks'), api('/api/v3/soar/runs')]);
  return head('SOAR Automation', 'Configurable response playbooks with safe simulation, approval gates, and rollback.') +
    `<div class="grid three">${pbs.map((p) => card(`${esc(p.name)}`, `<div class="actions" style="margin:0 0 8px">${pill(p.risk_level)}${p.requires_approval ? pill('APPROVAL REQ', 'amber') : pill('AUTO OK', 'green')}</div><p class="muted">${esc(p.description)}</p><div class="actions"><button class="btn sm" data-soar-id="${p.id}" data-soar-mode="SIMULATION">Simulate</button><button class="btn primary sm" data-soar-id="${p.id}" data-soar-mode="LIVE">Execute Live</button></div>`)).join('')}</div>` +
    card(`Execution History (${runs.length})`, `<div class="table-wrap"><table><thead><tr><th>PLAYBOOK</th><th>MODE</th><th>STATUS</th><th>TRIGGERED BY</th><th>APPROVED BY</th><th>TIME</th><th>ACTIONS</th></tr></thead><tbody>${runs.map((r) => `<tr><td>${esc(r.playbook_name)}</td><td>${pill(r.mode, r.mode === 'SIMULATION' ? 'teal' : 'amber')}</td><td>${pill(r.status, r.status === 'COMPLETED' ? 'green' : r.status === 'PENDING_APPROVAL' ? 'amber' : 'blue')}</td><td>${esc(r.triggered_by)}</td><td>${esc(r.approved_by || '—')}</td><td class="mono">${esc(r.created_at)}</td><td>${r.status === 'PENDING_APPROVAL' ? `<button class="btn primary sm" data-soar-approve="${r.id}">Approve</button>` : ''}${r.status === 'COMPLETED' && r.mode === 'LIVE' ? `<button class="btn sm" data-soar-rb="${r.id}">Rollback</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="7" class="empty">No playbook runs yet.</td></tr>'}</tbody></table></div>`);
}

async function ti() {
  const res = await api('/api/v3/ti');
  return head('Threat Intelligence', 'Offline threat-intel feed, IOC enrichment, and dataset import/export.', `<button class="btn sm" id="tiExpCsv">Export CSV</button><button class="btn sm" id="tiExpJson">Export JSON</button>`) +
    card('Offline IOC Enrichment & Feed Entry', `<div class="grid four"><input class="control mono" id="tiVal" placeholder="domain, IP, URL, or SHA-256"><select class="control" id="tiType"><option>domain</option><option>ip</option><option>url</option><option>sha256</option><option>email</option></select><select class="control" id="tiRep"><option>malicious</option><option selected>suspicious</option><option>benign</option></select><div class="actions" style="margin:0"><button class="btn teal" id="tiEnrichBtn">Enrich</button><button class="btn primary" id="tiAddBtn">Save IOC</button></div></div><div id="tiOut"></div>`) +
    card(`Threat Intelligence Feed (${res.total})`, `<div class="table-wrap"><table><thead><tr><th>INDICATOR</th><th>TYPE</th><th>REPUTATION</th><th>CONF</th><th>SOURCE</th><th>HITS</th><th>ACTION</th></tr></thead><tbody>${(res.items || []).map((x) => `<tr><td class="mono">${esc(x.ioc_value)}</td><td>${esc(x.ioc_type)}</td><td>${pill(x.reputation, x.reputation === 'malicious' ? 'red' : x.reputation === 'benign' ? 'green' : 'amber')}</td><td>${pct(x.confidence)}</td><td>${esc(x.source)}</td><td>${x.hit_count}</td><td><button class="btn sm" data-ti-del="${x.id}">Delete</button></td></tr>`).join('')}</tbody></table></div>`);
}

async function evidence() {
  const items = await api('/api/v3/evidence');
  return head('Digital Forensics Evidence Vault', 'SHA-256 integrity-verified artifact storage with chain-of-custody tracking.') +
    card('Collect Evidence Artifact', `<div class="grid three"><input class="control" id="evTitle" placeholder="Evidence title"><select class="control" id="evType"><option value="artifact">artifact</option><option value="email">email</option><option value="qr_image">qr_image</option><option value="log_excerpt">log_excerpt</option></select><input class="control" id="evFile" type="file"></div><div class="field"><textarea class="control" id="evText" style="min-height:60px" placeholder="Or paste raw log/header excerpt to preserve in vault…"></textarea></div><button class="btn primary" id="evSaveBtn">Store & Hash (SHA-256)</button>`) +
    card(`Vault Artifacts (${items.length})`, `<div class="table-wrap"><table><thead><tr><th>CODE</th><th>TITLE</th><th>SHA-256</th><th>SIZE</th><th>INTEGRITY</th><th>COLLECTED BY</th><th>ACTIONS</th></tr></thead><tbody>${items.map((e) => `<tr><td class="mono">${esc(e.evidence_code)}</td><td>${esc(e.title)}</td><td class="mono">${esc(e.sha256_hash.slice(0, 18))}…</td><td>${e.size_bytes} B</td><td>${pill(e.verified_ok ? 'VERIFIED' : 'FAILED', e.verified_ok ? 'green' : 'red')}</td><td>${esc(e.collected_by)}</td><td class="actions" style="margin:0"><button class="btn sm" data-ev-verify="${e.id}">Verify</button><button class="btn sm" data-ev-cust="${e.id}">Custody</button><button class="btn sm" data-ev-exp="${e.id}">Export</button></td></tr>`).join('') || '<tr><td colspan="7" class="empty">Vault is empty. Collect an artifact or run the SOAR evidence snapshot playbook.</td></tr>'}</tbody></table></div><div id="custOut"></div>`);
}

async function lists() {
  const items = await api('/api/lists');
  return head('IOC Management', 'Active allowlist & blocklist rules that override ML verdicts.') +
    card('Add IOC Rule', `<div class="grid four"><select class="control" id="lType"><option value="blocklist">blocklist</option><option value="allowlist">allowlist</option></select><select class="control" id="lIocType"><option value="domain">domain</option><option value="email">email</option><option value="ip">ip</option></select><input class="control mono" id="lVal" placeholder="evil.tk or safe.corp.local"><button class="btn primary" id="lAddBtn">Add Rule</button></div>`) +
    card(`Active Rules (${items.length})`, `<div class="table-wrap"><table><thead><tr><th>LIST</th><th>TYPE</th><th>VALUE</th><th>NOTE</th><th>ACTION</th></tr></thead><tbody>${items.map((x) => `<tr><td>${pill(x.list_type, x.list_type === 'blocklist' ? 'red' : 'green')}</td><td>${esc(x.ioc_type)}</td><td class="mono">${esc(x.value)}</td><td>${esc(x.note)}</td><td><button class="btn sm" data-l-del="${x.id}">Remove</button></td></tr>`).join('') || '<tr><td colspan="5" class="empty">No IOC rules configured.</td></tr>'}</tbody></table></div>`);
}

async function metrics() {
  const [m, fb] = await Promise.all([api('/api/metrics'), api('/api/feedback')]);
  return head('Model Performance & Feedback', 'Holdout benchmark transparency, measured latency, and feedback retraining.', `${pill('PENDING ' + fb.pending_retrain_count, 'teal')}<button class="btn primary sm" id="retrainBtn">↻ Retrain Models</button>`) +
    `<div class="grid two">
      ${card(esc(m.benchmark_label), ['precision', 'recall', 'f1', 'fpr', 'roc_auc', 'correlation_accuracy'].map((k) => `<div class="bar-row"><span class="mono">${k.toUpperCase()}</span><div class="bar"><i style="width:${Math.min(100, Number(m[k] || 0) * 100)}%"></i></div><span class="mono">${pct(m[k])}</span></div>`).join(''))}
      ${card('Measured Pipeline Latency', `<div class="bar-row"><span>P50</span><div class="bar"><i style="width:${Math.min(100, m.latency?.p50_ms || 0)}%"></i></div><span class="mono">${m.latency?.p50_ms ?? 0} ms</span></div><div class="bar-row"><span>P95</span><div class="bar"><i style="width:${Math.min(100, m.latency?.p95_ms || 0)}%"></i></div><span class="mono">${m.latency?.p95_ms ?? 0} ms</span></div><div class="bar-row"><span>Average</span><div class="bar"><i style="width:${Math.min(100, m.latency?.avg_ms || 0)}%"></i></div><span class="mono">${m.latency?.avg_ms ?? 0} ms</span></div>`)}
    </div>` +
    card('Per-Model Metrics', `<div class="code-box">${esc(pretty(m.model_metrics || {}))}</div>`);
}

async function users() {
  if (!currentUser || !['admin', 'manager'].includes(currentUser.role)) {
    return head('Analyst Management', 'RBAC user accounts, role assignments, and lockouts.') + card('Admin / Manager Sign-In Required', `<p class="muted">Sign in with an <b>admin</b> or <b>manager</b> account to manage SOC analysts.</p><button class="btn primary" onclick="openAuthModal()">Sign In</button>`);
  }
  const rows = await api('/api/v3/users');
  return head('Analyst Management', 'Role-Based Access Control (Admin, Manager, Analyst, Viewer).') +
    `<div class="grid four"><input class="control" id="uName" placeholder="username"><input class="control" id="uEmail" placeholder="email@corp.local"><select class="control" id="uRole"><option value="analyst">analyst</option><option value="manager">manager</option><option value="viewer">viewer</option><option value="admin">admin</option></select><button class="btn primary" id="uAddBtn">Create User</button></div>` +
    card(`Accounts (${rows.length})`, `<div class="table-wrap"><table><thead><tr><th>USERNAME</th><th>FULL NAME</th><th>EMAIL</th><th>ROLE</th><th>STATUS</th><th>FAILED</th><th>LAST LOGIN</th></tr></thead><tbody>${rows.map((u) => `<tr><td class="mono">${esc(u.username)}</td><td>${esc(u.full_name)}</td><td>${esc(u.email)}</td><td>${pill(u.role, 'teal')}</td><td>${pill(u.is_active ? 'ACTIVE' : 'DISABLED', u.is_active ? 'green' : 'red')}</td><td>${u.failed_attempts}</td><td class="mono">${esc(u.last_login_at || '—')}</td></tr>`).join('')}</tbody></table></div>`);
}

async function audit() {
  const res = await api('/api/v3/audit?limit=100');
  return head('Audit Logs', 'Immutable security event trail across logins, IOC updates, cases, evidence, and SOAR.') +
    card(`Audit Events (${res.total})`, `<div class="table-wrap"><table><thead><tr><th>TIME</th><th>ACTOR</th><th>ROLE</th><th>ACTION</th><th>RESOURCE</th><th>STATUS</th></tr></thead><tbody>${(res.items || []).map((r) => `<tr><td class="mono">${esc(r.created_at)}</td><td class="mono">${esc(r.actor)}</td><td>${pill(r.role, 'blue')}</td><td class="mono">${esc(r.action)}</td><td class="mono">${esc(r.resource_type)}:${esc(r.resource_id)}</td><td>${pill(r.status, r.status === 'success' ? 'green' : 'red')}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">No audit events recorded yet.</td></tr>'}</tbody></table></div>`);
}

async function settings() {
  const plugins = await api('/api/plugins');
  return head('Settings & Plugins', 'System safety configuration and modular detector/SOAR plugins.') +
    card('Security Guardrails', `<div class="actions" style="margin:0">${pill('ALLOW_LIVE_NETWORK_FETCH = False', 'green')}${pill('OFFLINE QR DECODING', 'teal')}${pill('STATIC SANDBOX ONLY', 'blue')}${pill('PBKDF2-SHA256 AUTH', 'teal')}</div>`) +
    `<div class="grid three">${plugins.map((p) => card(`${esc(p.name)}`, `<div class="actions" style="margin:0 0 8px">${pill(p.kind.toUpperCase(), 'blue')}${pill(p.enabled ? 'ENABLED' : 'DISABLED', p.enabled ? 'green' : 'amber')}</div><p class="muted">${esc(p.description)}</p><div class="actions"><button class="btn sm" data-plug-tog="${esc(p.id)}">${p.enabled ? 'Disable' : 'Enable'}</button><button class="btn primary sm" data-plug-run="${esc(p.id)}">Test Run</button></div>`)).join('')}</div><div id="plugOut"></div>`;
}

/* ---------- Event Binding ---------- */
function bind() {
  document.querySelectorAll('[data-open-inc]').forEach((el) => el.onclick = () => { selectedIncidentId = Number(el.dataset.openInc); nav('incidents'); });
  document.querySelectorAll('[data-sel-inc]').forEach((el) => el.onclick = () => { selectedIncidentId = Number(el.dataset.selInc); render(); });
  document.querySelectorAll('[data-inc-st]').forEach((b) => b.onclick = async () => {
    try { await api(`/api/incidents/${selectedIncidentId}/status`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: b.dataset.incSt }) }); toast('Status updated'); render(); } catch (e) { toast(e.message); }
  });
  if ($('#saveIncNote')) $('#saveIncNote').onclick = async () => {
    const note = $('#incNoteTxt').value.trim(); if (!note) return;
    await api(`/api/incidents/${selectedIncidentId}/notes`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ author: currentUser?.username || 'SOC Analyst', note }) });
    toast('Note saved'); render();
  };
  if ($('#soarQuickContain')) $('#soarQuickContain').onclick = async () => {
    const r = await api(`/api/incidents/${selectedIncidentId}/auto-contain`, { method: 'POST' });
    toast(`Contained ${r.contained_incidents.length} incident(s), blocked ${r.newly_blocklisted_iocs.length} IOC(s)`); render();
  };
  if ($('#createCaseFromInc')) $('#createCaseFromInc').onclick = async () => {
    const i = window.currentIncident;
    await api('/api/v3/cases', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: `Investigate ${i.incident_code}`, incident_id: i.id, priority: i.severity, assignee: currentUser?.username || 'analyst' }) });
    toast('SOC Case created'); nav('cases');
  };
  if ($('#dedupBtn')) $('#dedupBtn').onclick = async () => {
    const r = await api('/api/v3/alerts/deduplicate', { method: 'POST' });
    toast(`Collapsed ${r.collapsed} duplicate alert(s)`); render();
  };
  if ($('#expJson')) $('#expJson').onclick = () => download(`${window.currentIncident.incident_code}.json`, pretty(window.currentIncident), 'application/json');
  if ($('#expMd')) $('#expMd').onclick = async () => download(`${window.currentIncident.incident_code}.md`, await api(`/api/incidents/${window.currentIncident.id}/report?format=md`), 'text/markdown');
  if ($('#expHtml')) $('#expHtml').onclick = async () => download(`${window.currentIncident.incident_code}.html`, await api(`/api/incidents/${window.currentIncident.id}/report?format=html`), 'text/html');
  if ($('#expStix')) $('#expStix').onclick = async () => download(`${window.currentIncident.incident_code}-stix21.json`, pretty(await api(`/api/incidents/${window.currentIncident.id}/stix`)), 'application/json');

  // Graph
  if ($('#graphIncSel')) $('#graphIncSel').onchange = (e) => { selectedIncidentId = Number(e.target.value); render(); };
  document.querySelectorAll('[data-kc]').forEach((el) => el.onclick = () => {
    const n = window._kcNodes?.[el.dataset.kc];
    if (n && $('#kcOut')) $('#kcOut').innerHTML = `<b>${esc(n.kind.toUpperCase())}: ${esc(n.label)}</b> ${pill(n.severity)}<div class="code-box" style="margin-top:6px">${esc(pretty(n.detail))}</div>`;
  });

  // Ingest / QR / Batch / Cam
  for (const [id, path] of [['emailFile', '/api/ingest/email'], ['qrFile', '/api/ingest/qr'], ['logFile', '/api/logs/ingest']]) {
    const el = $('#' + id);
    if (el) el.onchange = async () => {
      if (!el.files[0]) return;
      const fd = new FormData(); fd.append('file', el.files[0]);
      try { lastResult = await api(path, { method: 'POST', body: fd }); toast('File processed'); nav(id === 'logFile' ? 'anomalies' : id === 'qrFile' ? 'qr' : 'email'); } catch (e) { toast(e.message); }
    };
  }
  if ($('#batchFiles')) $('#batchFiles').onchange = async () => {
    const fd = new FormData(); for (const f of $('#batchFiles').files) fd.append('files', f);
    try { lastBatch = await api('/api/ingest/batch', { method: 'POST', body: fd }); toast(`Batch done: ${lastBatch.total} items`); render(); } catch (e) { toast(e.message); }
  };
  if ($('#openCam')) $('#openCam').onclick = async () => {
    try { camStream = await navigator.mediaDevices.getUserMedia({ video: true }); $('#camBox').classList.remove('hidden'); $('#camVideo').srcObject = camStream; } catch (e) { toast('Camera error: ' + e.message); }
  };
  if ($('#closeCam')) $('#closeCam').onclick = () => { stopCamera(); $('#camBox')?.classList.add('hidden'); };
  if ($('#captureQr')) $('#captureQr').onclick = () => {
    const v = $('#camVideo'), c = $('#camCanvas'); c.width = v.videoWidth || 640; c.height = v.videoHeight || 480;
    c.getContext('2d').drawImage(v, 0, 0, c.width, c.height);
    c.toBlob(async (blob) => {
      const fd = new FormData(); fd.append('file', blob, 'webcam_qr.png');
      try { lastResult = await api('/api/ingest/qr', { method: 'POST', body: fd }); stopCamera(); toast(`Decoded ${lastResult.qr_count} QR(s)`); nav('qr'); } catch (e) { toast(e.message); }
    }, 'image/png');
  };
  if ($('#sampleBtn')) $('#sampleBtn').onclick = () => { $('#msgIn').value = 'Urgent: Your KYC is suspended. Verify immediately at http://paypa1.com/verify'; };
  if ($('#scanBtn')) $('#scanBtn').onclick = async () => {
    const fd = new FormData(); fd.append('raw_text', $('#msgIn').value); fd.append('subject', $('#subjIn').value); fd.append('recipient', $('#recIn').value);
    try { lastResult = await api('/api/ingest/email', { method: 'POST', body: fd }); toast('Message analyzed'); nav('email'); } catch (e) { toast(e.message); }
  };

  // URL Investigation
  if ($('#urlClassifyBtn')) $('#urlClassifyBtn').onclick = async () => {
    const r = await api('/api/classify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: $('#urlInvIn').value }) });
    $('#urlOut').innerHTML = `<div class="code-box">${esc(pretty(r))}</div>`;
  };
  if ($('#urlEnrichBtn')) $('#urlEnrichBtn').onclick = async () => {
    const r = await api('/api/v3/ti/enrich', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ indicator: $('#urlInvIn').value }) });
    $('#urlOut').innerHTML = `<div class="code-box">${esc(pretty(r))}</div>`;
  };
  if ($('#urlExplainBtn')) $('#urlExplainBtn').onclick = async () => {
    const r = await api('/api/classify/explain', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: $('#urlInvIn').value, from_qr: true }) });
    $('#urlOut').innerHTML = (r.counterfactuals || []).map((x) => `<div class="bar-row"><span>${esc(x.scenario)}</span><span class="muted">${esc(x.description)}</span>${pill(`${pct(x.perturbed_probability)} (${(x.delta * 100).toFixed(1)}%)`, x.delta < 0 ? 'green' : 'amber')}</div>`).join('') || '<p class="muted">No counterfactual changes.</p>';
  };

  // Anomalies
  if ($('#anomQ')) $('#anomQ').oninput = (e) => { anomalyFilter.q = e.target.value; render(); };
  if ($('#anomOnlyBtn')) $('#anomOnlyBtn').onclick = () => { anomalyFilter.only = !anomalyFilter.only; render(); };

  // Cases
  if ($('#createCaseBtn')) $('#createCaseBtn').onclick = async () => {
    if (!$('#cTitle').value.trim()) return toast('Enter a case title');
    await api('/api/v3/cases', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: $('#cTitle').value, priority: $('#cPrio').value, assignee: $('#cAssign').value }) });
    toast('Case created'); render();
  };
  document.querySelectorAll('[data-case-close]').forEach((b) => b.onclick = async () => {
    await api(`/api/v3/cases/${b.dataset.caseClose}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: 'CLOSED', resolution: 'Resolved by analyst' }) });
    toast('Case closed'); render();
  });

  // SOAR
  document.querySelectorAll('[data-soar-id]').forEach((b) => b.onclick = async () => {
    try { const r = await api('/api/v3/soar/run', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ playbook_id: b.dataset.soarId, mode: b.dataset.soarMode }) }); toast(`SOAR ${r.status} (${r.mode})`); render(); } catch (e) { toast(e.message); }
  });
  document.querySelectorAll('[data-soar-approve]').forEach((b) => b.onclick = async () => {
    try { await api(`/api/v3/soar/runs/${b.dataset.soarApprove}/approve`, { method: 'POST' }); toast('Playbook approved & executed'); render(); } catch (e) { toast(e.message); }
  });
  document.querySelectorAll('[data-soar-rb]').forEach((b) => b.onclick = async () => {
    try { await api(`/api/v3/soar/runs/${b.dataset.soarRb}/rollback`, { method: 'POST' }); toast('Playbook rolled back'); render(); } catch (e) { toast(e.message); }
  });

  // TI
  if ($('#tiEnrichBtn')) $('#tiEnrichBtn').onclick = async () => {
    const r = await api('/api/v3/ti/enrich', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ indicator: $('#tiVal').value }) });
    $('#tiOut').innerHTML = `<div class="code-box">${esc(pretty(r))}</div>`;
  };
  if ($('#tiAddBtn')) $('#tiAddBtn').onclick = async () => {
    await api('/api/v3/ti', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ioc_value: $('#tiVal').value, ioc_type: $('#tiType').value, reputation: $('#tiRep').value }) });
    toast('TI indicator saved'); render();
  };
  if ($('#tiExpCsv')) $('#tiExpCsv').onclick = async () => download('threat-intel.csv', await api('/api/v3/ti/export?format=csv'), 'text/csv');
  if ($('#tiExpJson')) $('#tiExpJson').onclick = async () => download('threat-intel.json', pretty(await api('/api/v3/ti/export?format=json')), 'application/json');
  document.querySelectorAll('[data-ti-del]').forEach((b) => b.onclick = async () => { await api(`/api/v3/ti/${b.dataset.tiDel}`, { method: 'DELETE' }); render(); });

  // Evidence Vault
  if ($('#evSaveBtn')) $('#evSaveBtn').onclick = async () => {
    const fd = new FormData(); fd.append('title', $('#evTitle').value || 'Evidence Artifact'); fd.append('evidence_type', $('#evType').value);
    if ($('#evFile').files[0]) fd.append('file', $('#evFile').files[0]);
    else if ($('#evText').value.trim()) fd.append('text_content', $('#evText').value);
    else return toast('Upload a file or paste text');
    await api('/api/v3/evidence', { method: 'POST', body: fd }); toast('Stored with SHA-256 hash'); render();
  };
  document.querySelectorAll('[data-ev-verify]').forEach((b) => b.onclick = async () => {
    const r = await api(`/api/v3/evidence/${b.dataset.evVerify}/verify`, { method: 'POST' }); toast(r.verified_ok ? 'SHA-256 Integrity Verified ✓' : 'INTEGRITY MISMATCH!'); render();
  });
  document.querySelectorAll('[data-ev-cust]').forEach((b) => b.onclick = async () => {
    const r = await api(`/api/v3/evidence/${b.dataset.evCust}/custody`);
    $('#custOut').innerHTML = card(`Chain of Custody — ${esc(r.evidence_code)}`, `<div class="code-box">${esc(pretty(r.events))}</div>`);
  });
  document.querySelectorAll('[data-ev-exp]').forEach((b) => b.onclick = () => { window.open(`${API}/api/v3/evidence/${b.dataset.evExp}/export`, '_blank'); });

  // IOC Lists
  if ($('#lAddBtn')) $('#lAddBtn').onclick = async () => {
    await api('/api/lists', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ list_type: $('#lType').value, ioc_type: $('#lIocType').value, value: $('#lVal').value }) }); toast('IOC rule added'); render();
  };
  document.querySelectorAll('[data-l-del]').forEach((b) => b.onclick = async () => { await api(`/api/lists/${b.dataset.lDel}`, { method: 'DELETE' }); render(); });

  // Metrics & Retrain
  if ($('#retrainBtn')) $('#retrainBtn').onclick = async () => {
    if (!confirm('Retrain ML models with queued feedback?')) return;
    const r = await api('/api/feedback/retrain', { method: 'POST' }); toast(`Retrained with ${r.samples_incorporated} label(s)`); render();
  };

  // Users
  if ($('#uAddBtn')) $('#uAddBtn').onclick = async () => {
    try {
      await api('/api/v3/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: $('#uName').value, email: $('#uEmail').value, role: $('#uRole').value, password: 'ChangeMe@2026!' }) });
      toast('User created (temp password: ChangeMe@2026!)'); render();
    } catch (e) { toast(e.message); }
  };

  // Plugins
  document.querySelectorAll('[data-plug-tog]').forEach((b) => b.onclick = async () => { await api(`/api/plugins/${b.dataset.plugTog}/toggle`, { method: 'POST' }); render(); });
  document.querySelectorAll('[data-plug-run]').forEach((b) => b.onclick = async () => {
    const r = await api(`/api/plugins/${b.dataset.plugRun}/run`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'upi://pay?pa=scam@bank', text: 'Enter your 2FA code' }) });
    $('#plugOut').innerHTML = card(`Plugin Output: ${esc(b.dataset.plugRun)}`, `<div class="code-box">${esc(pretty(r))}</div>`);
  });
}

// Global paste QR scan
window.addEventListener('paste', async (e) => {
  for (const item of e.clipboardData?.items || []) {
    if (item.type.startsWith('image/')) {
      const fd = new FormData(); fd.append('file', item.getAsFile(), 'paste_qr.png');
      try { lastResult = await api('/api/ingest/qr', { method: 'POST', body: fd }); toast(`Clipboard QR decoded (${lastResult.qr_count})`); nav('qr'); } catch (err) { toast(err.message); }
      break;
    }
  }
});

// Live SSE stream
try {
  const es = new EventSource(API + '/api/stream');
  for (const ev of ['threat_detected', 'incident_created', 'incident_updated', 'notification']) {
    es.addEventListener(ev, () => { refreshNotifications(); if (page === 'dashboard') render(); });
  }
} catch {}

async function health() {
  try { await api('/health'); $('#apiStatus').className = 'status-pill'; $('#apiStatus').innerHTML = '<i></i><span>API v3</span>'; }
  catch { $('#apiStatus').className = 'status-pill offline'; $('#apiStatus').innerHTML = '<i></i><span>OFFLINE</span>'; }
}

updateUserUI();
health();
refreshNotifications();
render();
setInterval(health, 15000);
