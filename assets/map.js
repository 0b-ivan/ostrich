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
        .then(function (t) { if (t) { box.innerHTML = t; if (window.ostrichReindex) window.ostrichReindex(); } })
        .catch(function () {});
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
  // Mausrad: nur nach Klick in die Karte oder mit Strg/Cmd (Trackpad-Pinch sendet Strg), sonst scrollt die Seite.
  // Kleine, weiche Schritte: der Wert hängt von der Scrollstärke ab und ist je Ereignis begrenzt.
  var armed = false;
  box.addEventListener('mouseleave', function () { armed = false; });
  box.addEventListener('wheel', function (e) {
    if (!armed && !e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    var d = e.deltaMode === 1 ? e.deltaY * 16 : e.deltaMode === 2 ? e.deltaY * 100 : e.deltaY;
    d = Math.max(-60, Math.min(60, d));
    var f = frac(e);
    zoomAt(Math.exp(-d * (e.ctrlKey ? 0.012 : 0.004)), f[0], f[1]);
  }, { passive: false });
  box.addEventListener('dblclick', function (e) {
    var f = frac(e);
    zoomAt(1.5, f[0], f[1]);
  });
  box.addEventListener('pointerdown', function (e) {
    armed = true;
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

  // Live: Karte alle 5 s neu zeichnen (neue Ziele, Alterung) und jede echte Anfrage als Puls zeigen.
  // Pulse kommen vom Server (/map/events, Abfrage jede Sekunde): ein Puls je erlaubter Anfrage,
  // Hin (Ring): Gerät -> Ostrich-Server -> Zielort, zurück (gefüllt): die Antwort. Aus dem Cache beantwortete Anfragen laufen nur bis zum Server und zurück. Geblockte Anfragen haben keinen Zielort.
  if (box.getAttribute('data-live') === '1') {
    var NS = 'http://www.w3.org/2000/svg';
    var MAXP = 20, MAXFAT = 8, WIN = 900;
    var layer = document.createElementNS(NS, 'g');
    layer.setAttribute('class', 'pls');
    var tmap = {}, dmap = {}, seq = null, active = [], raf = 0, lastFrag = 0;
    // Bewegung aus (Systemeinstellung „Bewegung reduzieren“): keine Pulse. Gilt auch, wenn man das während der
    // Seite umstellt; laufende Pulse verschwinden dann sofort.
    var motion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
    var still = !!(motion && motion.matches);
    function stop() {
      active = [];
      if (raf) { cancelAnimationFrame(raf); raf = 0; }
      while (layer.firstChild) layer.removeChild(layer.firstChild);
    }
    if (motion) {
      var onMotion = function (e) { still = e.matches; if (still) stop(); };
      if (motion.addEventListener) motion.addEventListener('change', onMotion);
      else if (motion.addListener) motion.addListener(onMotion);
    }

    function reindex() {
      tmap = {}; dmap = {};
      var s = svg();
      if (!s) return;
      s.appendChild(layer);
      Array.prototype.forEach.call(s.querySelectorAll('path[data-t]'), function (p) { tmap[p.getAttribute('data-t')] = p; });
      Array.prototype.forEach.call(s.querySelectorAll('path[data-d]'), function (p) {
        p.getAttribute('data-d').split('|').forEach(function (n) { dmap[n] = p; });
      });
    }
    function redraw(force) {
      var now = Date.now();
      if (!force && now - lastFrag < 2000) return;
      lastFrag = now;
      var q = new URLSearchParams(location.search);
      q.set('frag', '1');
      fetch('/map?' + q.toString(), { credentials: 'same-origin' })
        .then(function (r) { return r.ok ? r.text() : null; })
        .then(function (t) { if (t) { box.innerHTML = t; reindex(); } })
        .catch(function () {});
    }
    function pulse(e, fat, delay) {
      var tp = tmap[e.k];
      if (!tp) { redraw(false); return; }          // neues Ziel: Karte neu zeichnen lassen
      var sp = e.d ? dmap[e.d] : null;
      if (e.c && !sp) return;                       // aus dem Cache und Gerät ohne Strang: nichts zu zeigen
      var l1 = sp ? sp.getTotalLength() : 0, l2 = e.c ? 0 : tp.getTotalLength();
      var v = svg().viewBox.baseVal, k = box.clientWidth / v.width;
      var c = document.createElementNS(NS, 'circle');
      c.setAttribute('r', ((fat ? 5.5 : 3.2) / k).toFixed(2));
      c.setAttribute('class', 'pl rq');             // Hin: Ring (Anfrage), zurück: gefüllt (Antwort)
      c.style.display = 'none';
      layer.appendChild(c);
      var leg = Math.max(400, Math.min(1600, 300 + (l1 + l2) * k * 1.2));
      active.push({ c: c, sp: sp, tp: tp, l1: l1, l2: l2, at: performance.now() + delay, leg: leg, back: false });
      if (!raf) raf = requestAnimationFrame(frame);
    }
    function frame(now) {
      raf = 0;
      active = active.filter(function (p) {
        var t = (now - p.at) / p.leg;                // 0..1 Hin, 1..2 zurück
        if (t < 0) return true;
        if (t >= 2 || !p.c.parentNode || (p.tp && !p.tp.ownerSVGElement)) { if (p.c.parentNode) p.c.parentNode.removeChild(p.c); return false; }
        var back = t >= 1;
        if (back && !p.back) { p.back = true; p.c.setAttribute('class', 'pl'); }
        var f = back ? 2 - t : t;                    // Weg entlang Gerät -> Server -> Ziel, zurück rückwärts
        var d = f * (p.l1 + p.l2), path = p.tp;
        if (d < p.l1) path = p.sp; else d -= p.l1;
        var pt = path.getPointAtLength(d);
        p.c.setAttribute('cx', pt.x.toFixed(1)); p.c.setAttribute('cy', pt.y.toFixed(1));
        p.c.style.display = '';
        return true;
      });
      if (active.length) raf = requestAnimationFrame(frame);
    }
    function poll() {
      fetch('/map/events' + (seq === null ? '' : '?after=' + seq), { credentials: 'same-origin' })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) {
          if (!j) return;
          var first = seq === null;
          seq = j.seq;
          if (first || still || document.hidden || !j.ev.length) return;
          var ev = j.ev, t0 = ev[0].m, fat = {};
          ev.forEach(function (e, i) {
            if (i < MAXP) pulse(e, false, Math.min(WIN, e.m - t0));
            else fat[e.k] = e;                       // Rest: ein dicker Puls je Ziel
          });
          Object.keys(fat).slice(0, MAXFAT).forEach(function (k) { pulse(fat[k], true, WIN / 2); });
        })
        .catch(function () {});
    }
    window.ostrichReindex = reindex;
    reindex();
    setInterval(function () { if (!document.hidden) redraw(true); }, 5000);
    setInterval(poll, 1000);
    poll();
  }

  // Echte Breite mitgeben, damit Schrift und Punkte in Pixeln stimmen.
  var q = new URLSearchParams(location.search), bw = Math.round(box.clientWidth);
  if (bw && Math.abs((+q.get('bw') || 980) - bw) > 40) refresh();
})();
