// Auswahlfelder mit data-auto senden ihr Formular sofort. Ohne JavaScript bleibt der OK-Knopf.
document.querySelectorAll('select[data-auto]').forEach(function (s) {
  s.addEventListener('change', function () { s.form.submit(); });
  var b = s.form.querySelector('button');
  if (b) b.hidden = true;
});
