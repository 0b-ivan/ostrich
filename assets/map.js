// Karte: Zoomen (Mausrad, Pinch, Doppelklick) und Verschieben (Ziehen). Nur eine Zugabe:
// Ohne JavaScript gehen alle Funktionen über die Links. Der Server zeichnet die Karte, wir fragen nur neu an.
(function () {
  'use strict';
  var box = document.getElementById('mapc');
  if (!box || !window.fetch) return;
  var W = 1800, H = 710, TOP = 84, S = 5;
  var timer = null, pointers = {}, last = 0, moved = 0;

  function svg() { return box.querySelector('svg'); }
  function getView() {
    var v = svg().viewBox.baseVal;
    return { x: v.x, y: v.y, w: v.width };
  }
  function clamp(v) {
    v.w = Math.max(100, Math.min(W, v.w));
    var h = v.w * H / W;
    v.x = Math.max(0, Math.min(W - v.w, v.x));
    v.y = Math.max(0, Math.min(H - h, v.y));
    return v;
  }
  function apply(v) {
    var h = v.w * H / W;
    svg().setAttribute('viewBox', v.x + ' ' + v.y + ' ' + v.w + ' ' + h);
  }
  // Nach kurzer Ruhe: vom Server neu zeichnen lassen (Labels, Punktabstand, Grenzen passen sich an).
  function refresh() {
    clearTimeout(timer);
    timer = setTimeout(function () {
      var v = getView(), q = new URLSearchParams(location.search);
      var h = v.w * H / W;
      q.set('w', Math.round(v.w));
      q.set('cx', ((v.x + v.w / 2) / S - 180).toFixed(2));
      q.set('cy', (TOP - (v.y + h / 2) / S).toFixed(2));
      q.set('bw', Math.round(box.clientWidth));
      history.replaceState(null, '', '?' + q.toString());
      q.set('frag', '1');
      fetch('/map?' + q.toString(), { credentials: 'same-origin' })
        .then(function (r) { return r.ok ? r.text() : null; })
        .then(function (t) { if (t) box.innerHTML = t; })
        .catch(function () {})
        ;
    }, 180);
  }
  function zoomAt(f, fx, fy) {
    var v = getView(), h = v.w * H / W;
    var ax = v.x + v.w * fx, ay = v.y + h * fy;
    v.w /= f; clamp(v);
    var h2 = v.w * H / W;
    v.x = ax - v.w * fx; v.y = ay - h2 * fy;
    clamp(v); apply(v); refresh();
  }
  function frac(e) {
    var r = box.getBoundingClientRect();
    return [(e.clientX - r.left) / r.width, (e.clientY - r.top) / r.height];
  }
  function dist() {
    var p = Object.keys(pointers).map(function (k) { return pointers[k]; });
    return Math.hypot(p[0][0] - p[1][0], p[0][1] - p[1][1]);
  }
  box.addEventListener('wheel', function (e) {
    e.preventDefault();
    var f = frac(e);
    zoomAt(e.deltaY < 0 ? 1.3 : 1 / 1.3, f[0], f[1]);
  }, { passive: false });
  box.addEventListener('dblclick', function (e) {
    var f = frac(e);
    zoomAt(2, f[0], f[1]);
  });
  box.addEventListener('pointerdown', function (e) {
    pointers[e.pointerId] = [e.clientX, e.clientY];
    moved = 0;
    last = Object.keys(pointers).length === 2 ? dist() : 0;
  });
  box.addEventListener('pointermove', function (e) {
    var o = pointers[e.pointerId];
    if (!o) return;
    pointers[e.pointerId] = [e.clientX, e.clientY];
    var n = Object.keys(pointers).length;
    if (n === 1) {
      moved += Math.abs(e.clientX - o[0]) + Math.abs(e.clientY - o[1]);
      if (moved < 4) return;
      if (!box.hasPointerCapture(e.pointerId)) box.setPointerCapture(e.pointerId);
      var v = getView(), k = box.clientWidth / v.w;
      v.x -= (e.clientX - o[0]) / k; v.y -= (e.clientY - o[1]) / k;
      clamp(v); apply(v); refresh();
    } else if (n === 2) {
      var d = dist();
      if (last) zoomAt(d / last, 0.5, 0.5);
      last = d; moved = 99;
    }
  });
  function up(e) { delete pointers[e.pointerId]; last = 0; }
  box.addEventListener('pointerup', up);
  box.addEventListener('pointercancel', up);
  // Ein Ziehen soll keinen Link öffnen.
  box.addEventListener('click', function (e) {
    if (moved >= 4) { e.preventDefault(); e.stopPropagation(); moved = 0; }
  }, true);
  box.style.touchAction = 'none';

  // Live: Karte alle 5 s neu zeichnen lassen, ohne die Seite neu zu laden (Zoom und Scroll bleiben).
  if (box.getAttribute('data-live') === '1') {
    setInterval(function () {
      if (document.hidden) return;
      var q = new URLSearchParams(location.search);
      q.set('frag', '1');
      fetch('/map?' + q.toString(), { credentials: 'same-origin' })
        .then(function (r) { return r.ok ? r.text() : null; })
        .then(function (t) { if (t) box.innerHTML = t; })
        .catch(function () {});
    }, 5000);
  }

  // Echte Breite mitgeben, damit Schrift und Punkte in Pixeln stimmen.
  var q = new URLSearchParams(location.search), bw = Math.round(box.clientWidth);
  if (bw && Math.abs((+q.get('bw') || 980) - bw) > 40) refresh();
})();
