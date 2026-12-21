// Live-Kacheln der Statistik: alle 10 Sekunden das Fragment neu holen, nur bei sichtbarem Tab.
(function () {
  var el = document.getElementById('live');
  if (!el || !window.fetch) return;
  var url = el.getAttribute('data-url');
  function tick() {
    if (document.hidden) return;
    fetch(url, { credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (t) { if (t) el.innerHTML = t; })
      .catch(function () {});
  }
  setInterval(tick, 10000);
  document.addEventListener('visibilitychange', tick);
})();
