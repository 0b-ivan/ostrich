// Kopieren-Knöpfe: Wert in die Zwischenablage. Ohne JavaScript bleiben die Knöpfe versteckt, die Werte sind markierbar.
(function () {
  'use strict';
  var btns = document.querySelectorAll('[data-copy]');
  function fallback(text) {
    var t = document.createElement('textarea');
    t.value = text; t.setAttribute('readonly', ''); t.style.position = 'fixed'; t.style.opacity = '0';
    document.body.appendChild(t); t.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(t);
  }
  Array.prototype.forEach.call(btns, function (b) {
    b.hidden = false;
    b.addEventListener('click', function () {
      var text = b.getAttribute('data-copy');
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).catch(function () { fallback(text); });
      } else { fallback(text); }
      var old = b.textContent; b.textContent = 'Kopiert';
      setTimeout(function () { b.textContent = old; }, 1500);
    });
  });
})();
