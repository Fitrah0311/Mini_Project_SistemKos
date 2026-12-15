// Konfirmasi sebelum aksi hapus (file eksternal karena CSP melarang inline script)
document.addEventListener("submit", function (e) {
  var msg = e.target.dataset.confirm;
  if (msg && !window.confirm(msg)) e.preventDefault();
});
