const esc = s => String(s ?? '').replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const $ = id => document.getElementById(id);
let page = 1, pages = 1;

async function load() {
  const p = new URLSearchParams({ page, per_page: 15, q: $('q').value, severity: $('severity').value });
  const r = await fetch('/api/attacks?' + p);
  if (r.status === 401) { location = '/login'; return; }
  const d = await r.json();
  pages = d.pages;
  $('rows').innerHTML = d.items.length ? d.items.map(a => `
    <tr><td>${a.id}</td><td>${esc(a.timestamp)}</td><td>${esc(a.src_ip)}</td><td>${esc(a.dst_ip)}</td>
    <td>${esc(a.protocol)}</td><td>${esc(a.attack_type)}</td>
    <td><span class="badge sev-${esc(a.severity)}">${esc(a.severity)}</span></td>
    <td>${Math.round(a.probability * 100)}%</td></tr>`).join('')
    : '<tr><td colspan="8" class="text-center text-muted py-4">No attacks found</td></tr>';
  $('summary').textContent = `${d.total} attack(s) · page ${d.page} of ${d.pages}`;
  $('prev').disabled = page <= 1;
  $('next').disabled = page >= pages;
}

$('filters').addEventListener('submit', e => { e.preventDefault(); page = 1; load(); });
$('prev').addEventListener('click', () => { if (page > 1) { page--; load(); } });
$('next').addEventListener('click', () => { if (page < pages) { page++; load(); } });
load();
setInterval(load, 10000);
