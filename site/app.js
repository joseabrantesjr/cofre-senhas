document.querySelectorAll('.code').forEach(function (box) {
  var pre = box.querySelector('pre');
  if (!pre || !navigator.clipboard) { return; }
  var btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'copy';
  btn.textContent = 'Copiar';
  btn.setAttribute('aria-label', 'Copiar comandos');
  btn.addEventListener('click', function () {
    navigator.clipboard.writeText(pre.innerText.trim()).then(function () {
      btn.textContent = 'Copiado';
      setTimeout(function () { btn.textContent = 'Copiar'; }, 1800);
    });
  });
  box.appendChild(btn);
});
