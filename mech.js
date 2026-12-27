/* mech.js - the mechanisms HUD. No library, no dependency on system.js.
   The served markup already says stage 1 of 6 with the first segment lit, so the
   page is correct with this file blocked. All this does is move the marker as you
   read, and the number it moves is a count of rows, never a measurement. */
(function () {
  var hud = document.getElementById('mech-hud');
  if (!hud) return;
  var list = document.querySelector('#mechanisms .mech');
  if (!list) return;
  var rows = [].filter.call(list.children, function (el) { return !el.classList.contains('beat'); });
  var out = document.getElementById('hud-stage');
  var segs = hud.querySelectorAll('.seg i');
  if (!rows.length) return;

  var current = 0;
  function set(i) {
    if (i === current) return;
    current = i;
    if (out) out.textContent = String(i + 1);
    for (var s = 0; s < segs.length; s++) segs[s].className = s <= i ? 'on' : '';
  }
  function tick() {
    var line = window.innerHeight * 0.45, best = 0;
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i].getBoundingClientRect();
      if (r.top <= line) best = i;          /* the last row that has reached the line */
    }
    set(best);
  }
  /* the HUD sticks under the header, and the header is two rows tall on a phone,
     so its height is measured rather than assumed */
  function height() {
    var bar = document.querySelector('.topbar') || document.querySelector('header');
    /* only a header that stays on screen takes space away from the bar */
    var sticks = bar && /sticky|fixed/.test(getComputedStyle(bar).position);
    var barH = sticks ? bar.getBoundingClientRect().height : 0;
    var hudH = hud.getBoundingClientRect().height;
    hud.style.setProperty('--hud-top', Math.round(barH) + 'px');
    /* an anchor jump lands under the sticky stack, which is the header plus this
       bar, not the header alone. The offset is the measured pair. */
    var sec = document.getElementById('mechanisms');
    if (sec) sec.style.scrollMarginTop = Math.round(barH + hudH + 8) + 'px';
    /* a page whose header scrolls away has nothing for the bar to sit under, and a
       bar pinned to the viewport edge reads as a foreign strip there */
    hud.classList.toggle('hud-static', !sticks);
  }
  height();
  window.addEventListener('resize', height);
  /* the header wraps on a phone and the fonts arrive after first paint, so the
     stack is measured again once both have settled */
  window.addEventListener('load', height);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(height);

  var queued = false;
  function onScroll() {
    if (queued) return;
    queued = true;
    requestAnimationFrame(function () { queued = false; tick(); });
  }
  window.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('resize', onScroll);
  tick();
})();
