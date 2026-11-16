/* public/assets/js/dashboard.js
   Visual behaviour only. No data is saved or fetched here.
   1. Open/close the sidebar on mobile.
   2. Filter the "Recent entries" list by category (just hides/shows items already on the page). */

(function () {
    'use strict';

    /* 1. Mobile sidebar ------------------------------------------------ */
    var sidebar = document.getElementById('sidebar');
    var menuBtn = document.getElementById('menuBtn');
    var scrim = document.getElementById('scrim');

    function setMenu(open) {
        sidebar.classList.toggle('is-open', open);
        scrim.hidden = !open;
        menuBtn.setAttribute('aria-expanded', String(open));
        menuBtn.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    }

    if (sidebar && menuBtn && scrim) {
        menuBtn.addEventListener('click', function () {
            setMenu(!sidebar.classList.contains('is-open'));
        });
        scrim.addEventListener('click', function () { setMenu(false); });
        document.addEventListener('keydown', function (event) {
            if (event.key === 'Escape') { setMenu(false); }
        });
    }

    /* 2. Category filter ----------------------------------------------- */
    var chips = document.querySelectorAll('.chip');
    var entries = document.querySelectorAll('#entryList .entry');
    var emptyState = document.getElementById('emptyState');

    chips.forEach(function (chip) {
        chip.addEventListener('click', function () {
            var filter = chip.getAttribute('data-filter');
            var visible = 0;

            chips.forEach(function (c) { c.classList.toggle('is-active', c === chip); });

            entries.forEach(function (entry) {
                var show = filter === 'all' || entry.getAttribute('data-category') === filter;
                entry.hidden = !show;
                if (show) { visible++; }
            });

            if (emptyState) { emptyState.hidden = visible > 0; }
        });
    });
})();