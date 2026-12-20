// Sicherung: Exportdatei wählen und ihren Inhalt ins Textfeld laden.
// Nur eine Zugabe: ohne JavaScript fügst du den Inhalt von Hand ein.
(function () {
  'use strict';
  var f = document.getElementById('bkfile'), t = document.getElementById('bkdata');
  if (!f || !t || !window.FileReader) return;
  f.hidden = false;
  f.parentNode.hidden = false;
  f.addEventListener('change', function () {
    var file = f.files && f.files[0];
    if (!file) return;
    var r = new FileReader();
    r.onload = function () { t.value = String(r.result); };
    r.readAsText(file);
  });
})();
