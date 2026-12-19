// Log live: Schalter „Live“ lädt die Tabelle alle 3 s neu, ohne die Seite neu zu laden und ohne die Filter zu verlieren.
// Nur eine Zugabe: ohne JavaScript bleibt der Schalter versteckt, die Seite lässt sich wie bisher neu laden.
(function () {
  'use strict';
  var btn = document.getElementById('livebtn'), box = document.getElementById('logbox');
  if (!btn || !box || !window.fetch) return;
  var timer = null, KEY = 'ostrich-log-live';
  function tick() {
    if (document.hidden) return;
    var q = new URLSearchParams(location.search);
    q.set('frag', '1');
    fetch('/log?' + q.toString(), { credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (t) { if (t !== null && timer) box.innerHTML = t; })
      .catch(function () {});
  }
  function set(on) {
    clearInterval(timer);
    timer = on ? setInterval(tick, 3000) : null;
    btn.textContent = on ? '[ Live: an ]' : '[ Live: aus ]';
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    try { localStorage.setItem(KEY, on ? '1' : '0'); } catch (e) {}
    if (on) tick();
  }
  btn.hidden = false;
  btn.addEventListener('click', function () { set(!timer); });
  var saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) {}
  set(saved === '1');
})();
