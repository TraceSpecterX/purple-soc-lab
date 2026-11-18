/* Ebro Games · interacciones del portal (sin dependencias) */
(function () {
  'use strict';
  var root = document.documentElement;
  root.classList.add('js');

  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* 1. Cabecera: fondo al hacer scroll */
  var header = document.querySelector('.site-header');
  if (header) {
    var lastY = window.scrollY;
    var onScroll = function () {
      var y = window.scrollY;
      header.classList.toggle('is-scrolled', y > 24);
      /* Al bajar tras el primer pantallazo se desvanece; al subir reaparece */
      if (y <= 24 || y < lastY) { header.classList.remove('is-hidden'); }
      else if (y > lastY && y > 320) { header.classList.add('is-hidden'); }
      lastY = y;
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
  }

  /* 2. Revelado de elementos al entrar en pantalla */
  var items = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window && !reduce) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
      });
    }, { threshold: 0.15 });
    items.forEach(function (el) { io.observe(el); });
  } else {
    items.forEach(function (el) { el.classList.add('in'); });
  }

  /* 3. Pantalla de carga: una vez por sesión, sin romper si el almacenamiento falla */
  var splash = document.getElementById('splash');
  if (splash) {
    var seen = false;
    try { seen = sessionStorage.getItem('eg_splash') === '1'; } catch (err) { seen = false; }
    if (seen || reduce) {
      splash.remove();
    } else {
      try { sessionStorage.setItem('eg_splash', '1'); } catch (err) { /* sin almacenamiento: no pasa nada */ }
      setTimeout(function () {
        splash.classList.add('done');
        setTimeout(function () { splash.remove(); }, 700);
      }, 1700);
    }
  }
})();
