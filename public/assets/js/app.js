/* public/assets/js/app.js
   Shared by every page. Small conveniences only: nothing here is a security check,
   the PHP server still validates everything. */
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

    /* 3. CAPTCHA refresh buttons (no inline scripts) */
    document.querySelectorAll('[data-captcha-refresh]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var img = document.getElementById(btn.getAttribute('data-captcha-refresh'));
            if (img) {
                img.src = 'captcha.php?refresh=' + Date.now();
            }
            var field = document.getElementById('captcha');
            if (field) {
                field.value = '';
            }
        });
    });

    /* 4. Login lockout countdown & disabled controls */
    var lockoutBanner = document.getElementById('lockout-banner');
    if (lockoutBanner) {
        var remaining = Number(lockoutBanner.getAttribute('data-lockout-seconds') || 0);
        var timerEl = document.getElementById('lockout-timer');
        var submitBtn = document.getElementById('login-submit-btn');
        var regLink = document.getElementById('register-link');
        if (remaining > 0) {
            var lockInterval = setInterval(function () {
                remaining -= 1;
                if (remaining <= 0) {
                    clearInterval(lockInterval);
                    lockoutBanner.hidden = true;
                    if (submitBtn) submitBtn.disabled = false;
                    if (regLink) {
                        regLink.classList.remove('is-disabled');
                        regLink.removeAttribute('aria-disabled');
                        regLink.removeAttribute('tabindex');
                    }
                    return;
                }
                if (timerEl) timerEl.textContent = String(remaining);
            }, 1000);
        }
    }

    /* 5. OTP resend 60-second countdown */
    var resendBtn = document.getElementById('resend-otp-btn');
    if (resendBtn) {
        var wait = Number(resendBtn.getAttribute('data-resend-wait') || 0);
        if (wait > 0) {
            var resendInterval = setInterval(function () {
                wait -= 1;
                if (wait <= 0) {
                    clearInterval(resendInterval);
                    resendBtn.disabled = false;
                    resendBtn.textContent = 'Resend OTP';
                    return;
                }
                resendBtn.textContent = 'Resend OTP (' + wait + 's)';
            }, 1000);
        }
    }

    /* 6. Password strength meter on Reset Password form */
    var meterForm = document.querySelector('[data-password-meter-form]');
    var pw = document.getElementById('password');
    var confirmPw = document.getElementById('confirm_password');
    if (meterForm && pw && confirmPw) {
        var sLabel = document.getElementById('password-strength-label');
        var sFill = document.getElementById('password-strength-fill');
        var sList = document.getElementById('password-checklist');
        var updateMeter = function () {
            var text = pw.value;
            var rules = {
                length: text.length >= 8 && text.length <= 64,
                letter: /[A-Za-z\p{L}]/u.test(text),
                number: /\d/.test(text),
                match: confirmPw.value.length > 0 && confirmPw.value === text
            };
            Object.keys(rules).forEach(function (k) {
                var item = sList && sList.querySelector('[data-rule="' + k + '"]');
                if (item) item.classList.toggle('is-met', rules[k]);
            });
            var meetsCore = rules.length && rules.letter && rules.number;
            var hasSpecial = /[^A-Za-z0-9]/.test(text);
            var label = 'Not checked';
            var score = 0;
            if (text) {
                if (!meetsCore) {
                    label = 'Weak';
                    score = 1;
                } else if (text.length >= 12 && hasSpecial) {
                    label = 'Strong';
                    score = 4;
                } else {
                    label = 'Medium';
                    score = 3;
                }
            }
            if (sLabel) sLabel.textContent = label;
            if (sFill) {
                sFill.style.width = (text ? score * 25 : 0) + '%';
                sFill.setAttribute('data-strength', text ? String(score) : '0');
            }
            pw.setCustomValidity(text && !meetsCore ? 'Weak password cannot be submitted.' : '');
            confirmPw.setCustomValidity(confirmPw.value && confirmPw.value !== text ? 'The passwords do not match.' : '');
        };
        pw.addEventListener('input', updateMeter);
        confirmPw.addEventListener('input', updateMeter);
        updateMeter();
    } else if (pw && confirmPw) {
        var check = function () {
            confirmPw.setCustomValidity(confirmPw.value && confirmPw.value !== pw.value ? 'The passwords do not match.' : '');
        };
        pw.addEventListener('input', check);
        confirmPw.addEventListener('input', check);
    }

    /* 7. Idle session timeout warning (1 minute before auto-logout) */
    var idleTimeout = Number(document.body.getAttribute('data-idle-timeout') || 0);
    var idleWarn = Number(document.body.getAttribute('data-idle-warning') || 60);
    if (idleTimeout > 0) {
        var lastActivity = Date.now();
        var warnBanner = null;
        var resetIdle = function () {
            lastActivity = Date.now();
            if (warnBanner) {
                warnBanner.hidden = true;
            }
        };
        ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach(function (evt) {
            document.addEventListener(evt, resetIdle, { passive: true });
        });
        setInterval(function () {
            var elapsed = Math.floor((Date.now() - lastActivity) / 1000);
            var left = idleTimeout - elapsed;
            if (left <= 0) {
                window.location.href = 'logout.php?idle=1';
                return;
            }
            if (left <= idleWarn) {
                if (!warnBanner) {
                    warnBanner = document.createElement('div');
                    warnBanner.className = 'idle-warning-banner';
                    warnBanner.setAttribute('role', 'alert');
                    document.body.appendChild(warnBanner);
                }
                warnBanner.hidden = false;
                warnBanner.textContent = 'You will be logged out due to inactivity in ' + left + ' second(s). Move your mouse or press a key to stay signed in.';
            }
        }, 1000);
    }

    /* 8. Word counter: <textarea data-counter="#someId"> */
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

    /* 9. Search a list already on the page */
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
