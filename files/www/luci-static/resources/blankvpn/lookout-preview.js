(function () {
  var nav = document.querySelectorAll('[data-open]');
  var pages = document.querySelectorAll('.page');
  var toast = document.getElementById('toast');
  var toastTimer;
  function showToast(message) {
    toast.textContent = message;
    toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toast.classList.remove('show'); }, 2700);
  }
  nav.forEach(function (button) {
    button.addEventListener('click', function () {
      var target = button.getAttribute('data-open');
      nav.forEach(function (item) { item.classList.toggle('on', item === button); });
      pages.forEach(function (page) { page.classList.toggle('on', page.id === target); });
      window.scrollTo({ top:0, behavior:'instant' });
    });
  });
  document.getElementById('theme').addEventListener('click', function () {
    var root = document.documentElement;
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
  });
  document.querySelectorAll('[data-demo-action]').forEach(function (button) {
    button.addEventListener('click', function () {
      showToast('Visual preview only — ' + button.getAttribute('data-demo-action') + ' does not change your router.');
    });
  });
})();
