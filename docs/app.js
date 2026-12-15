// Plays docs/run.json: the events of one recorded run and the alerts the Sigma rules raised.
// Address options: ?autoplay=1 starts at once, ?speed=16 sets the speed, ?t=20 jumps to second 20.
(async function () {
  const $ = (id) => document.getElementById(id);
  const esc = (text) => String(text ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
  const run = await (await fetch('run.json')).json();
  const params = new URLSearchParams(location.search);
  const X = (lon) => ((lon + 180) / 360) * 1000;
  const Y = (lat) => ((90 - lat) / 180) * 500;
  const home = run.honeypot;
  const duration = Math.max(...run.events.map((e) => e.t), ...run.alerts.map((a) => a.t)) + 1;

  $('land').setAttribute('d', window.LAND);
  $('recorded').textContent = `Recorded ${run.recorded.replace('T', ' ').slice(0, 19)} UTC by sensor ${run.sensor}: ${run.events.length} events, ${run.alerts.length} alerts in ${duration.toFixed(0)} seconds.`;
  $('scrub').max = duration.toFixed(1);

  const placeOf = (ip) => run.places[ip];
  const attackerOf = Object.fromEntries(run.attackers.map((a) => [a.ip, a]));

  // Static tables: the result of the whole run.
  $('matrix').querySelector('tbody').innerHTML = run.attackers.map((a) => `
    <tr><td>${esc(a.name)}<br><code>${esc(a.ip)}</code></td><td>${esc(placeOf(a.ip)?.label ?? '')}</td>
    <td>${Object.keys(a.fired).length ? Object.entries(a.fired).map(([r, n]) => `<code>${esc(r)}</code> ×${n}`).join('<br>') : 'nothing, as expected'}</td>
    <td class="${a.ok ? 'ok' : 'bad'}">${a.ok ? 'yes' : 'no: ' + esc([...a.missing, ...a.unexpected].join(', '))}</td></tr>`).join('');
  const alertsPer = {};
  for (const al of run.alerts) for (const t of al.techniques) alertsPer[t] = (alertsPer[t] ?? 0) + 1;
  $('techniques').querySelector('tbody').innerHTML = run.techniques.map((t) => `
    <tr><td><a href="${esc(t.url)}">${esc(t.id)}</a> ${esc(t.name)}</td>
    <td>${run.rules.filter((r) => r.techniques.includes(t.id)).map((r) => `<code>${esc(r.name)}</code>`).join('<br>')}</td>
    <td>${alertsPer[t.id] ?? 0}</td></tr>`).join('');

  const arcPath = (from) => {
    const x1 = X(from.lon), y1 = Y(from.lat), x2 = X(home.lon), y2 = Y(home.lat);
    const mx = (x1 + x2) / 2, my = (y1 + y2) / 2 - Math.hypot(x2 - x1, y2 - y1) * 0.25;
    return `M${x1.toFixed(1)},${y1.toFixed(1)} Q${mx.toFixed(1)},${my.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`;
  };
  const line = (e) => {
    const what = e.event === 'command' ? `$ ${e.command}`
      : e.event === 'http_request' ? `${e.method} ${e.path} → ${e.status}`
      : e.username !== undefined ? `${e.event.replace('_', ' ')} ${e.username}:${e.password ?? ''}`
      : e.event.replace('_', ' ');
    return `<li class="p-${e.proto}"><span>${e.t.toFixed(1).padStart(5)}</span> ${esc(e.ip)} ${esc(e.proto)} ${esc(what)}</li>`;
  };

  let now = Number(params.get('t') ?? 0), playing = false, last = null;
  let speed = Number(params.get('speed') ?? $('speed').value);
  if (![...$('speed').options].some((o) => Number(o.value) === speed)) $('speed').add(new Option(`${speed}x`, speed));
  $('speed').value = String(speed);
  let drawnEvents = -1, drawnAlerts = -1;

  function draw() {
    const shown = run.events.filter((e) => e.t <= now);
    const raised = run.alerts.filter((a) => a.t <= now);
    const seen = [...new Set(shown.map((e) => e.ip))];
    $('n-events').textContent = shown.length;
    $('n-alerts').textContent = raised.length;
    $('n-attackers').textContent = seen.length;
    $('clock').textContent = `${now.toFixed(1)} s`;
    $('scrub').value = now.toFixed(1);
    if (shown.length !== drawnEvents) {
      $('feed').innerHTML = shown.slice(-16).reverse().map(line).join('');
      drawnEvents = shown.length;
    }
    if (raised.length !== drawnAlerts) {
      $('alerts').innerHTML = raised.slice().reverse().map((a) => `
        <li><span class="lvl ${esc(a.level)}">${esc(a.level)}</span> ${esc(a.title)}
        <span class="tech">${a.techniques.map(esc).join(', ')} · ${esc(attackerOf[a.src_ip]?.name ?? a.src_ip)}</span>
        <span class="ev mono">${esc(a.evidence)}</span></li>`).join('');
      drawnAlerts = raised.length;
    }
    // Lines stay visible about one second of screen time, whatever the speed.
    const keep = Math.max(1.5, speed * 0.9);
    const hotIps = new Set(raised.map((a) => a.src_ip));
    $('arcs').innerHTML = shown.filter((e) => now - e.t < keep && placeOf(e.ip)).map((e) =>
      `<path class="arc ${e.proto}" d="${arcPath(placeOf(e.ip))}" style="opacity:${(1 - (now - e.t) / keep).toFixed(2)}"/>`).join('');
    const rings = raised.filter((a) => now - a.t < keep && placeOf(a.src_ip)).map((a) => {
      const p = placeOf(a.src_ip), age = (now - a.t) / keep;
      return `<circle class="ring" cx="${X(p.lon)}" cy="${Y(p.lat)}" r="${(6 + age * 16).toFixed(1)}" style="opacity:${(1 - age).toFixed(2)}"/>`;
    }).join('');
    $('pins').innerHTML = seen.filter(placeOf).map((ip) => {
      const p = placeOf(ip);
      return `<circle class="pin${hotIps.has(ip) ? ' hot' : ''}" cx="${X(p.lon)}" cy="${Y(p.lat)}" r="5"><title>${esc(p.label)} (invented): ${esc(attackerOf[ip]?.name ?? ip)}</title></circle>
        <text class="pinlabel" x="${X(p.lon) + 7}" y="${Y(p.lat) - 6}">${esc(p.label.split(',')[0])}</text>`;
    }).join('') + rings + `<circle class="honeypot" cx="${X(home.lon)}" cy="${Y(home.lat)}" r="7"><title>${esc(home.label)}</title></circle>
      <text class="pinlabel" x="${X(home.lon) + 10}" y="${Y(home.lat) + 4}">Honeypot</text>`;
    window.__replay = { now, duration, done: now >= duration, events: shown.length, alerts: raised.length, totalEvents: run.events.length, totalAlerts: run.alerts.length };
  }

  function frame(stamp) {
    if (!playing) return;
    if (last !== null) now = Math.min(duration, now + ((stamp - last) / 1000) * speed);
    last = stamp;
    draw();
    if (now >= duration) return setPlaying(false);
    requestAnimationFrame(frame);
  }
  function setPlaying(on) {
    playing = on;
    last = null;
    $('play').textContent = on ? 'Pause' : now >= duration ? 'Play again' : 'Play';
    if (on) {
      if (now >= duration) now = 0;
      requestAnimationFrame(frame);
    }
  }
  $('play').addEventListener('click', () => setPlaying(!playing));
  $('restart').addEventListener('click', () => { now = 0; draw(); setPlaying(true); });
  $('speed').addEventListener('change', (e) => { speed = Number(e.target.value); });
  $('scrub').addEventListener('input', (e) => { now = Number(e.target.value); draw(); });
  draw();
  if (params.get('autoplay') === '1') setPlaying(true);
})();
