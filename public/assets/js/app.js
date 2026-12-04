/* public/assets/js/app.js
   Shared by every page. Small conveniences only: nothing here is a security check,
   the PHP server still validates everything.
   1 Mobile menu · 2 Show/hide password · 3 Password match hint · 4 Word counter · 5 List search */
(function () {
    'use strict';

    /* 1. Mobile sidebar */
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
        menuBtn.addEventListener('click', function () { setMenu(!sidebar.classList.contains('is-open')); });
        scrim.addEventListener('click', function () { setMenu(false); });
        document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { setMenu(false); } });
    }

    /* 2. Show/hide password buttons */
    document.querySelectorAll('input[type="password"]').forEach(function (input) {
        var wrap = document.createElement('div');
        wrap.className = 'input-wrap';
        input.parentNode.insertBefore(wrap, input);
        wrap.appendChild(input);

        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'toggle-pw';
        btn.textContent = 'Show';
        btn.addEventListener('click', function () {
            var hidden = input.type === 'password';
            input.type = hidden ? 'text' : 'password';
            btn.textContent = hidden ? 'Hide' : 'Show';
        });
        wrap.appendChild(btn);
    });

    /* 3. "Passwords match" hint (the server must still check this) */
    var pw = document.getElementById('password');
    var confirmPw = document.getElementById('confirm_password');
    if (pw && confirmPw) {
        var check = function () {
            confirmPw.setCustomValidity(confirmPw.value && confirmPw.value !== pw.value ? 'The passwords do not match.' : '');
        };
        pw.addEventListener('input', check);
        confirmPw.addEventListener('input', check);
    }

    /* 4. Word counter: <textarea data-counter="#someId"> */
    document.querySelectorAll('textarea[data-counter]').forEach(function (box) {
        var out = document.querySelector(box.getAttribute('data-counter'));
        if (!out) { return; }
        var update = function () {
            var text = box.value.trim();
            var n = text === '' ? 0 : text.split(/\s+/).length;
            out.textContent = n + (n === 1 ? ' word' : ' words');
        };
        box.addEventListener('input', update);
        update();
    });

    /* 5. Search a list already on the page: <input data-search-target="#list" data-search-empty="#msg">
          Each item needs a data-search="lowercase words" attribute. */
    document.querySelectorAll('input[data-search-target]').forEach(function (input) {
        var items = document.querySelectorAll(input.getAttribute('data-search-target') + ' [data-search]');
        var empty = document.querySelector(input.getAttribute('data-search-empty'));
        input.addEventListener('input', function () {
            var term = input.value.trim().toLowerCase();
            var shown = 0;
            items.forEach(function (item) {
                var match = item.getAttribute('data-search').indexOf(term) !== -1;
                item.hidden = !match;
                if (match) { shown++; }
            });
            if (empty) { empty.hidden = shown > 0; }
        });
    });
})();
