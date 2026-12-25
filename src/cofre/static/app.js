(function () {
  "use strict";
  var CLEAR_MS = 30000;
  var meta = document.querySelector('meta[name="csrf-token"]');
  var csrf = meta ? meta.content : "";
  var hideTimer = null;
  var clipTimer = null;

  function announce(msg) {
    var live = document.getElementById("live");
    if (live) { live.textContent = msg; }
  }

  function postJson(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-CSRF-Token": csrf,
        "X-Requested-With": "fetch"
      },
      body: JSON.stringify(body || {})
    }).then(function (resp) {
      return resp.json().then(function (data) {
        if (!resp.ok) { throw new Error((data.error && data.error.message) || "Erro inesperado."); }
        return data;
      });
    });
  }

  function hideSecret() {
    var out = document.getElementById("secret");
    if (out) { out.value = ""; out.type = "password"; }
    announce("Senha ocultada.");
  }

  document.addEventListener("click", function (ev) {
    var reveal = ev.target.closest("[data-reveal]");
    if (reveal) {
      postJson(reveal.dataset.url).then(function (data) {
        var out = document.getElementById("secret");
        out.value = data.password;
        out.type = "text";
        announce("Senha revelada por 30 segundos.");
        clearTimeout(hideTimer);
        hideTimer = setTimeout(hideSecret, CLEAR_MS);
      }).catch(function (err) { announce(err.message); window.alert(err.message); });
      return;
    }
    var copy = ev.target.closest("[data-copy]");
    if (copy) {
      var field = document.getElementById(copy.dataset.copy);
      if (!field || !field.value) { announce("Revele a senha antes de copiar."); return; }
      navigator.clipboard.writeText(field.value).then(function () {
        announce("Senha copiada. A área de transferência será limpa em 30 segundos.");
        clearTimeout(clipTimer);
        clipTimer = setTimeout(function () { navigator.clipboard.writeText(""); }, CLEAR_MS);
      }).catch(function () { announce("Não foi possível copiar."); });
      return;
    }
    var gen = ev.target.closest("[data-generate]");
    if (gen) {
      var classes = Array.prototype.map.call(
        document.querySelectorAll('input[name="gen-class"]:checked'), function (c) { return c.value; });
      var length = parseInt(document.getElementById("gen-length").value, 10);
      postJson(gen.dataset.url, { length: length, classes: classes }).then(function (data) {
        var target = document.getElementById(gen.dataset.target);
        target.value = data.password;
        target.type = "text";
        announce("Senha gerada.");
      }).catch(function (err) { announce(err.message); window.alert(err.message); });
    }
  });
})();
