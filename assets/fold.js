// Listen-Seite: Welche Abschnitte offen sind, bleibt nach dem Speichern erhalten (nur diese Sitzung).
// Nur eine Zugabe: ohne JavaScript gelten die Voreinstellungen der Seite.
(function () {
  'use strict';
  var KEY = 'ostrich-fold', saved = {};
  try { saved = JSON.parse(sessionStorage.getItem(KEY) || '{}'); } catch (e) {}
  document.querySelectorAll('details.fold').forEach(function (d) {
    if (d.id in saved) d.open = saved[d.id];
    d.addEventListener('toggle', function () {
      saved[d.id] = d.open;
      try { sessionStorage.setItem(KEY, JSON.stringify(saved)); } catch (e) {}
    });
  });
})();
