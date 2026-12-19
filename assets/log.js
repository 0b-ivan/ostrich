// Log: Filter wirken sofort, „live“ lädt die Liste alle 3 s nach. Beides ohne Neuladen der Seite.
// Nur eine Zugabe: ohne JavaScript bleibt der Schalter versteckt und der Filtern-Knopf sichtbar.
(function () {
  'use strict';
  var btn = document.getElementById('livebtn'), box = document.getElementById('logbox'),
      form = document.getElementById('logfilter');
  if (!box || !window.fetch) return;
  var timer = null, KEY = 'ostrich-log-live', wait = null;

  function load() {
    var q = new URLSearchParams(location.search);
    q.set('frag', '1');
    return fetch('/log?' + q.toString(), { credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (t) { if (t !== null) box.innerHTML = t; })
      .catch(function () {});
  }
  function tick() { if (!document.hidden) load(); }

  if (form) {
    var go = form.querySelector('.jsoff');
    if (go) go.hidden = true;
    var apply = function () {
      var p = new URLSearchParams(new FormData(form));
      ['aktion', 'geraet', 'q'].forEach(function (k) {
        var v = p.get(k);
        if (v === null || v === '' || (k === 'aktion' && v === 'alle')) p.delete(k);
      });
      var qs = p.toString();
      history.replaceState(null, '', '/log' + (qs ? '?' + qs : ''));
      load();
    };
    form.addEventListener('change', apply);
    form.addEventListener('input', function (e) {
      if (e.target.name !== 'q') return;
      clearTimeout(wait);
      wait = setTimeout(apply, 250);
    });
    form.addEventListener('submit', function (e) { e.preventDefault(); apply(); });
  }

  if (!btn) return;
  function set(on) {
    clearInterval(timer);
    timer = on ? setInterval(tick, 3000) : null;
    btn.textContent = on ? '● live' : '○ live';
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
