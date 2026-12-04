/* public/assets/js/dashboard.js
   Visual behaviour only (the mobile menu is in app.js). No data is saved or fetched here.
   Filter the "Recent entries" list by category (just hides/shows items already on the page). */

(function () {
    'use strict';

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