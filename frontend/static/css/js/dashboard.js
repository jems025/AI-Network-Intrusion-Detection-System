const esc = s => String(s ?? '').replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const $ = id => document.getElementById(id);
const palette = ['#dc3545', '#fd7e14', '#ffc107', '#0d6efd', '#6f42c1', '#198754'];

const timeline = new Chart($('timelineChart'), {
  type: 'line',
  data: { labels: [], datasets: [{ label: 'Attacks', data: [], borderColor: '#dc3545',
          backgroundColor: 'rgba(220,53,69,.15)', fill: true, tension: .3 }] },
  options: { plugins: { legend: { display: false } },
             scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
});
const types = new Chart($('typeChart'), {
  type: 'doughnut',
  data: { labels: [], datasets: [{ data: [], backgroundColor: palette }] },
  options: { plugins: { legend: { position: 'bottom' } } }
});

function setBadge(m) {
  const b = $('monitorBadge');
  b.className = 'badge fs-6 text-bg-' + (m.online ? 'success' : 'danger');
  b.textContent = m.online
    ? `● Monitoring active · ${m.interface || 'default'} · ${m.last_heartbeat} UTC`
    : `● Monitor offline${m.status && m.status !== 'never connected' ? ' – ' + m.status : ''}`;
}

function renderAlerts(list) {
  $('alertRows').innerHTML = list.length ? list.map(a => `
    <tr class="${a.acknowledged ? 'ack-row' : ''}">
      <td>${esc(a.created_at)}</td>
      <td><span class="badge sev-${esc(a.severity)}">${esc(a.severity)}</span></td>
      <td>${esc(a.src_ip)}</td><td>${esc(a.message)}</td>
      <td class="text-end">${a.acknowledged ? '✔' :
        `<button class="btn btn-sm btn-outline-secondary" data-ack="${a.id}">Acknowledge</button>`}</td>
    </tr>`).join('')
    : '<tr><td colspan="5" class="text-center text-muted py-4">No alerts yet</td></tr>';
}

async function refresh() {
  try {
    const r = await fetch('/api/stats');
    if (r.status === 401) { location = '/login'; return; }
    const s = await r.json();
    setBadge(s.monitor);
    $('kFlows').textContent = s.total_flows;
    $('kAttacks').textContent = s.total_attacks;
    $('k24').textContent = s.attacks_24h;
    $('kUnack').textContent = s.unacknowledged;
    timeline.data.labels = s.timeline.labels;
    timeline.data.datasets[0].data = s.timeline.values;
    timeline.update();
    types.data.labels = s.types.labels;
    types.data.datasets[0].data = s.types.values;
    types.update();
    renderAlerts(s.recent_alerts);
  } catch (e) {
    const b = $('monitorBadge');
    b.className = 'badge fs-6 text-bg-warning';
    b.textContent = 'Backend unreachable';
  }
}

$('alertRows').addEventListener('click', async e => {
  const id = e.target.dataset.ack;
  if (!id) return;
  await fetch(`/api/alerts/${id}/ack`, { method: 'POST' });
  refresh();
});

refresh();
setInterval(refresh, 5000);
