'use strict';
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const num = (v, d = 2) => (v === null || v === undefined || v === '') ? '—' : (typeof v === 'number' ? (Number.isInteger(v) ? v : v.toFixed(d)) : v);
const pct = (v) => v === null || v === undefined ? '—' : (v * 100).toFixed(0) + '%';
const ts = (v) => (v || '').replace('T', ' ').slice(0, 19) || '—';

const TIER = {
  T0: { c: '#34d399', t: 'no action' }, T1: { c: '#fbbf24', t: 'alert' },
  T2: { c: '#fb923c', t: 'controlled' }, T3: { c: '#f43f5e', t: 'auto response' },
};
const tierBadge = (t) => { const x = TIER[t] || { c: '#64748b' }; return `<span class="badge" style="background:${x.c}1f;color:${x.c};border:1px solid ${x.c}4d">${t || '—'}</span>`; };
const statusBadge = (s) => {
  const m = { success: '#34d399', failed: '#f43f5e', skipped: '#64748b', pending: '#fbbf24', none: '#475569', attack: '#f43f5e', benign: '#34d399' };
  const c = m[String(s || 'none').toLowerCase()] || '#64748b';
  return `<span class="badge" style="background:${c}1f;color:${c};border:1px solid ${c}4d">${s || '—'}</span>`;
};
async function getJSON(u) { const r = await fetch(u); if (!r.ok) throw new Error(u + ' ' + r.status); return r.json(); }

/* ---------- charts ---------- */
const charts = {};
Chart.defaults.color = '#8a98b3';
Chart.defaults.borderColor = 'rgba(148,163,184,.08)';
Chart.defaults.font.family = 'Inter';
Chart.defaults.font.size = 11;
function upChart(id, type, data, opts = {}) {
  const base = { responsive: true, maintainAspectRatio: false, animation: { duration: 300 },
    plugins: { legend: { labels: { boxWidth: 10, usePointStyle: true, padding: 12 } } } };
  const o = { ...base, ...opts, plugins: { ...base.plugins, ...(opts.plugins || {}) } };
  if (charts[id]) { charts[id].data = data; charts[id].options = o; charts[id].update(); return; }
  charts[id] = new Chart($('#' + id), { type, data, options: o });
}

/* ---------- KPIs ---------- */
function kpi(icon, value, label, accent) {
  return `<div class="card p-4" style="position:relative;overflow:hidden">
    <div style="position:absolute;left:0;top:0;bottom:0;width:3px;background:${accent}"></div>
    <div class="flex items-center gap-3">
      <div class="grid place-items-center rounded-xl" style="width:42px;height:42px;background:${accent}1a;color:${accent};font-size:19px">${icon}</div>
      <div><div class="text-2xl font-extrabold text-white leading-none">${value}</div>
      <div class="text-[12px] mt-1" style="color:#8a98b3">${label}</div></div></div></div>`;
}
function tierChip(t, n) {
  const x = TIER[t];
  return `<div class="card p-4 flex items-center justify-between">
    <div><div class="text-[11px] font-bold" style="color:${x.c}">${t} · ${x.t}</div>
    <div class="text-[26px] font-extrabold text-white leading-tight mt-1">${n}</div></div>
    <span class="dot" style="width:12px;height:12px;background:${x.c};box-shadow:0 0 14px ${x.c}88"></span></div>`;
}
function renderKPIs(sum, runs) {
  const tiers = { T0: 0, T1: 0, T2: 0, T3: 0 };
  runs.forEach(r => { if (tiers[r.threshold_level] !== undefined) tiers[r.threshold_level]++; });
  const atk = sum.total_runs ? sum.attack_runs / sum.total_runs : 0;
  $('#kpis').innerHTML = [
    kpi('🧪', sum.total_runs ?? 0, 'Tổng phiên', '#818cf8'),
    kpi('🎯', (atk * 100).toFixed(0) + '%', 'Tỉ lệ tấn công', '#f43f5e'),
    kpi('⏱️', num(sum.avg_detection_latency_sec) + 's', 'Độ trễ phát hiện TB', '#22d3ee'),
    kpi('✅', sum.respond_success_rate === null ? '—' : pct(sum.respond_success_rate), 'Playbook thành công', '#34d399'),
  ].join('');
  $('#tiers').innerHTML = ['T0', 'T1', 'T2', 'T3'].map(t => tierChip(t, tiers[t])).join('');
  upChart('chTier', 'doughnut', {
    labels: ['T0 · no action', 'T1 · alert', 'T2 · controlled', 'T3 · auto'],
    datasets: [{ data: [tiers.T0, tiers.T1, tiers.T2, tiers.T3], backgroundColor: [TIER.T0.c, TIER.T1.c, TIER.T2.c, TIER.T3.c], borderWidth: 0, hoverOffset: 6 }]
  }, { cutout: '64%', plugins: { legend: { position: 'right' } } });
}
function renderCharts(ch) {
  const L = (ch.labels_distribution || []).slice(0, 8);
  upChart('chLabels', 'bar', { labels: L.map(x => x.predicted_label), datasets: [{ data: L.map(x => x.total), backgroundColor: '#818cf8', borderRadius: 5, barThickness: 15 }] },
    { indexAxis: 'y', plugins: { legend: { display: false } }, scales: { y: { grid: { display: false }, ticks: { font: { size: 10 } } } } });
  const lat = ch.latency_by_scenario || [];
  upChart('chLatency', 'bar', { labels: lat.map(x => x.scenario), datasets: [{ data: lat.map(x => x.avg_detection_latency_sec), backgroundColor: '#22d3ee', borderRadius: 5, maxBarThickness: 34 }] },
    { plugins: { legend: { display: false } }, scales: { x: { grid: { display: false }, ticks: { font: { size: 9 }, maxRotation: 35 } } } });
  const as = ch.action_success || [];
  upChart('chAction', 'bar', { labels: as.map(x => x.action), datasets: [
      { label: 'success', data: as.map(x => x.success), backgroundColor: '#34d399', borderRadius: 5, maxBarThickness: 46 },
      { label: 'fail', data: as.map(x => Math.max(0, (x.total || 0) - (x.success || 0))), backgroundColor: '#f43f5e', borderRadius: 5, maxBarThickness: 46 }] },
    { scales: { x: { stacked: true, grid: { display: false } }, y: { stacked: true, ticks: { precision: 0 } } } });
}

/* ---------- tables ---------- */
function renderRuns(items) {
  $('#runsCount').textContent = items.length + ' phiên';
  $('#runsBody').innerHTML = items.map(r => {
    const conf = r.binary_confidence != null ? (r.binary_confidence * 100).toFixed(1) + '%' : '—';
    const act = r.action_result && r.action_result !== 'none' ? r.action_result : (r.respond_status || 'none');
    return `<tr><td class="font-mono text-xs" style="color:#7c8aa5">${r.run_id ?? '—'}</td>
      <td class="text-slate-300">${r.scenario ?? '—'}</td><td class="font-medium text-slate-100">${r.predicted_label ?? '—'}</td>
      <td style="text-align:right" class="font-mono">${conf}</td><td style="text-align:center">${tierBadge(r.threshold_level)}</td>
      <td class="text-slate-300">${r.decision ?? '—'}</td><td class="font-mono text-xs" style="color:#67e8f9">${r.playbook_id ?? '—'}</td>
      <td style="text-align:center">${statusBadge(act)}</td><td style="text-align:right" class="font-mono">${num(r.detection_latency_sec)}</td>
      <td style="text-align:right" class="font-mono" style="color:#7c8aa5">${num(r.feature_latency_sec)}</td></tr>`;
  }).join('') || `<tr><td colspan="10" style="text-align:center;padding:30px;color:#64748b">Chưa có phiên nào</td></tr>`;
}
function renderInferences(items) {
  $('#infBody').innerHTML = items.map(r => `<tr>
    <td class="font-mono text-xs" style="color:#7c8aa5">${ts(r.created_at)}</td>
    <td class="font-mono text-xs">${r.pcap_file ?? '—'}</td>
    <td class="font-mono text-xs">${(r.src_ip ?? '—')} → ${(r.dst_ip ?? '—')}</td>
    <td style="text-align:center">${statusBadge(r.predicted_binary)}</td>
    <td style="text-align:right" class="font-mono">${r.binary_confidence != null ? (r.binary_confidence * 100).toFixed(1) + '%' : '—'}</td>
    <td class="font-medium text-slate-100">${r.predicted_label ?? '—'}</td>
    <td style="text-align:center">${tierBadge(r.decision_level)}</td>
    <td style="text-align:right" class="font-mono">${r.flow_count ?? '—'}</td></tr>`).join('')
    || `<tr><td colspan="8" style="text-align:center;padding:30px;color:#64748b">Chưa có suy luận</td></tr>`;
}
function renderActions(items) {
  $('#actionsBody').innerHTML = items.map(a => `<tr>
    <td class="font-mono text-xs" style="color:#7c8aa5">${ts(a.created_at)}</td><td class="text-slate-300">${a.action_type ?? '—'}</td>
    <td class="font-mono">${a.src_ip ?? '—'}</td><td class="text-slate-300">${a.target_host ?? '—'}</td>
    <td class="font-mono text-xs" style="color:#67e8f9">${a.playbook_name ?? '—'}</td>
    <td style="text-align:center">${statusBadge(a.status)}</td>
    <td style="text-align:right" class="font-mono" style="color:#7c8aa5">${a.return_code ?? '—'}</td></tr>`).join('')
    || `<tr><td colspan="7" style="text-align:center;padding:30px;color:#64748b">Chưa có hành động</td></tr>`;
}
function renderEvents(items) {
  $('#evBody').innerHTML = items.map(e => `<tr>
    <td class="font-mono text-xs" style="color:#7c8aa5">${ts(e.created_at)}</td><td class="text-slate-300">${e.source_type ?? '—'}</td>
    <td class="font-mono text-xs">${e.source_host ?? '—'}</td><td class="text-slate-300">${e.event_type ?? '—'}</td>
    <td class="text-slate-400 text-xs" style="white-space:normal;max-width:520px">${(e.message ?? '').slice(0, 160)}</td></tr>`).join('')
    || `<tr><td colspan="5" style="text-align:center;padding:30px;color:#64748b">Chưa có sự kiện</td></tr>`;
}

/* ---------- whitelist ---------- */
async function loadWhitelist() {
  const d = await getJSON('/api/whitelist?include_disabled=true');
  $('#wlBody').innerHTML = (d.items || []).map(w => `<tr>
    <td class="font-mono">${w.value}</td><td class="text-xs" style="color:#7c8aa5">${w.value_type}</td>
    <td class="text-slate-300">${w.reason ?? ''}</td><td style="text-align:center">${w.enabled ? '🟢' : '⚪'}</td>
    <td style="text-align:right"><button data-del="${w.id}" class="text-xs" style="color:#fb7185">Xóa</button></td></tr>`).join('')
    || `<tr><td colspan="5" style="text-align:center;padding:30px;color:#64748b">Trống</td></tr>`;
  $$('#wlBody [data-del]').forEach(b => b.onclick = async () => { await fetch('/api/whitelist/' + b.dataset.del, { method: 'DELETE' }); loadWhitelist(); });
}
$('#wlForm').onsubmit = async (e) => {
  e.preventDefault();
  const r = await fetch('/api/whitelist', { method: 'POST', body: new FormData(e.target) });
  const m = $('#wlMsg');
  if (r.ok) { m.style.color = '#34d399'; m.textContent = '✓ Đã thêm'; e.target.reset(); loadWhitelist(); }
  else { const j = await r.json().catch(() => ({})); m.style.color = '#fb7185'; m.textContent = '✗ ' + (j.detail || 'lỗi'); }
};

/* ---------- upload ---------- */
const fi = $('#pcapFile');
$('#drop').onclick = () => fi.click();
fi.onchange = () => { $('#fileName').textContent = fi.files[0]?.name || 'chưa chọn tệp'; $('#uploadBtn').disabled = !fi.files[0]; };
$('#uploadBtn').onclick = async () => {
  const f = fi.files[0]; if (!f) return;
  const fd = new FormData(); fd.append('file', f);
  const m = $('#upMsg'); m.style.color = '#8a98b3'; m.textContent = 'Đang tải lên…';
  const r = await fetch('/api/upload-pcap', { method: 'POST', body: fd });
  const j = await r.json().catch(() => ({}));
  if (r.ok) { m.style.color = '#34d399'; m.textContent = '✓ Đã nạp ' + j.saved_name; }
  else { m.style.color = '#fb7185'; m.textContent = '✗ ' + (j.detail || 'lỗi'); }
};

/* ---------- scroll-spy nav ---------- */
const links = $$('#nav a');
const secs = links.map(a => $(a.getAttribute('href')));
function spy() {
  const y = window.scrollY + 120; let cur = secs[0];
  secs.forEach(s => { if (s && s.offsetTop <= y) cur = s; });
  links.forEach(a => a.classList.toggle('active', a.getAttribute('href') === '#' + (cur?.id)));
}
window.addEventListener('scroll', spy, { passive: true });

/* ---------- main ---------- */
async function loadAll() {
  try {
    const [sum, runs, ch, dash] = await Promise.all([
      getJSON('/api/experiments/summary'), getJSON('/api/experiments/runs?limit=100'),
      getJSON('/api/experiments/charts'), getJSON('/api/dashboard'),
    ]);
    const items = runs.items || runs || [];
    renderKPIs(sum, items); renderRuns(items); renderCharts(ch);
    renderInferences(dash.inferences || []); renderActions(dash.actions || []); renderEvents(dash.raw_events || []);
    $('#apiDot').style.background = '#34d399'; $('#apiState').textContent = 'API online';
    $('#lastUpd').textContent = new Date().toLocaleTimeString('vi-VN');
  } catch (e) { $('#apiDot').style.background = '#f43f5e'; $('#apiState').textContent = 'API lỗi'; }
}
$('#refreshBtn').onclick = loadAll;
setInterval(() => { if ($('#autoRefresh').checked) loadAll(); }, 5000);
loadAll(); loadWhitelist();
