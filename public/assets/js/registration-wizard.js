/* Registration wizard: progressive enhancement only. PHP remains authoritative. */
(function () {
    'use strict';

    var form = document.getElementById('registration-wizard');
    var shell = document.querySelector('.register-shell');
    if (!form || !shell) return;

    var panels = Array.prototype.slice.call(form.querySelectorAll('.wizard-panel'));
    var navItems = Array.prototype.slice.call(document.querySelectorAll('[data-step-nav]'));
    var backButton = document.getElementById('wizard-back');
    var nextButton = document.getElementById('wizard-next');
    var submitButton = document.getElementById('wizard-submit');
    var progress = document.getElementById('wizard-progress-fill');
    var count = document.getElementById('wizard-count');
    var current = Math.max(0, Math.min(panels.length - 1, Number(shell.getAttribute('data-initial-step') || 0)));
    var visited = new Set([0]);

    form.classList.add('is-enhanced');
    document.body.classList.add('registration-page');

    function setStep(index, direction) {
        current = Math.max(0, Math.min(panels.length - 1, index));
        visited.add(current);

        panels.forEach(function (panel, i) {
            var active = i === current;
            panel.hidden = !active;
            panel.classList.toggle('is-active', active);
            panel.classList.remove('enter-from-left', 'enter-from-right');
            if (active) panel.classList.add(direction === 'back' ? 'enter-from-left' : 'enter-from-right');
        });

        navItems.forEach(function (item, i) {
            item.classList.toggle('is-active', i === current);
            item.classList.toggle('is-complete', i < current);
            var button = item.querySelector('.step-number');
            if (button) button.textContent = i < current ? '✓' : String(i + 1).padStart(2, '0');
            item.setAttribute('aria-current', i === current ? 'step' : 'false');
        });

        progress.style.width = ((current + 1) / panels.length * 100) + '%';
        count.textContent = String(current + 1).padStart(2, '0') + ' / ' + String(panels.length).padStart(2, '0');
        backButton.hidden = current === 0;
        nextButton.hidden = current === panels.length - 1;
        submitButton.hidden = current !== panels.length - 1;

        if (current === panels.length - 1) updateReview();
        var heading = panels[current].querySelector('h2');
        if (heading) heading.setAttribute('tabindex', '-1');
        if (heading) heading.focus({ preventScroll: true });
    }

    function currentFields() {
        return Array.prototype.slice.call(panels[current].querySelectorAll('input, select, textarea'))
            .filter(function (field) { return !field.disabled && field.type !== 'hidden'; });
    }

    function validateCurrent() {
        var fields = currentFields();
        for (var i = 0; i < fields.length; i++) {
            var field = fields[i];
            if (field.id === 'confirm_password') {
                var password = document.getElementById('password');
                field.setCustomValidity(field.value && password && field.value !== password.value ? 'The passwords do not match.' : '');
            }
            if (field.id === 'birthdate') {
                var ageVal = calculateAge(field.value);
                field.setCustomValidity(ageVal !== null && ageVal < 18 ? 'You must be at least 18 years old to register.' : '');
            }
            if (field.id === 'password') {
                var pwVal = field.value;
                var weak = pwVal.length < 8 || pwVal.length > 64 || !/[A-Za-z\p{L}]/u.test(pwVal) || !/\d/.test(pwVal);
                field.setCustomValidity(weak ? 'Weak password cannot be submitted. Use 8–64 chars with at least one letter and one number.' : '');
            }
            if (!field.checkValidity()) {
                field.reportValidity();
                field.focus();
                return false;
            }
        }

        if (current === 3) {
            var questions = Array.prototype.slice.call(panels[current].querySelectorAll('select[name="questions[]"]')).map(function (select) { return select.value; });
            if (questions.some(function (value) { return !value; }) || new Set(questions).size !== 3) {
                var first = panels[current].querySelector('select[name="questions[]"]');
                first.setCustomValidity('Please choose three different security questions.');
                first.reportValidity();
                first.focus();
                first.setCustomValidity('');
                return false;
            }
        }
        return true;
    }

    nextButton.addEventListener('click', function () {
        if (validateCurrent()) setStep(current + 1, 'next');
    });
    backButton.addEventListener('click', function () { setStep(current - 1, 'back'); });

    navItems.forEach(function (item, index) {
        item.addEventListener('click', function () {
            if (index < current && visited.has(index)) setStep(index, 'back');
        });
        item.setAttribute('title', index < current ? 'Return to this completed step' : 'Complete the steps in order');
    });

    form.addEventListener('submit', function (event) {
        if (current !== panels.length - 1 || !validateCurrent()) {
            event.preventDefault();
            return;
        }
        submitButton.disabled = true;
        submitButton.classList.add('is-loading');
        submitButton.innerHTML = 'Preparing verification… <span aria-hidden="true">✦</span>';
    });

    function updateReview() {
        var first = value('first_name');
        var middle = value('middle_name');
        var family = value('family_name');
        var extension = value('name_extension');
        var fullName = [first, middle, family, extension].filter(Boolean).join(' ');
        setReview('full-name', fullName);
        ['id_number', 'email', 'username', 'diary_title'].forEach(function (id) { setReview(id, value(id)); });
        setReview('preferred_language', value('preferred_language'));
    }
    function value(id) {
        var element = document.getElementById(id);
        return element ? element.value.trim() : '';
    }
    function setReview(key, text) {
        var element = document.querySelector('[data-review="' + key + '"]');
        if (element) element.textContent = text || 'Not provided yet';
    }

    /* Auto-calculate read-only age from birthdate */
    var birthdateInput = document.getElementById('birthdate');
    var ageInput = document.getElementById('age');
    function calculateAge(dateStr) {
        if (!dateStr) return null;
        var parts = dateStr.split('-');
        if (parts.length !== 3) return null;
        var dob = new Date(Number(parts[0]), Number(parts[1]) - 1, Number(parts[2]));
        if (isNaN(dob.getTime())) return null;
        var today = new Date();
        var age = today.getFullYear() - dob.getFullYear();
        var m = today.getMonth() - dob.getMonth();
        if (m < 0 || (m === 0 && today.getDate() < dob.getDate())) age--;
        return age;
    }
    function syncAge() {
        if (!birthdateInput || !ageInput) return;
        var age = calculateAge(birthdateInput.value);
        ageInput.value = age !== null && age >= 0 ? String(age) : '';
        birthdateInput.setCustomValidity(age !== null && age < 18 ? 'You must be at least 18 years old to register.' : '');
    }
    if (birthdateInput && ageInput) {
        birthdateInput.addEventListener('change', syncAge);
        birthdateInput.addEventListener('input', syncAge);
        syncAge();
    }

    /* Live username availability check */
    var usernameInput = document.getElementById('username');
    var usernameHint = document.getElementById('username-availability');
    var usernameTimer = null;
    if (usernameInput && usernameHint) {
        usernameInput.addEventListener('input', function () {
            clearTimeout(usernameTimer);
            var val = usernameInput.value.trim();
            if (!/^[A-Za-z0-9_]{6,20}$/.test(val)) {
                usernameHint.textContent = '';
                return;
            }
            usernameHint.textContent = 'Checking availability…';
            usernameTimer = setTimeout(function () {
                fetch('check_username.php?username=' + encodeURIComponent(val))
                    .then(function (r) { return r.json(); })
                    .then(function (data) {
                        if (usernameInput.value.trim() !== val) return;
                        if (!data.valid) {
                            usernameHint.textContent = '';
                        } else if (data.available) {
                            usernameHint.textContent = 'Username is available.';
                            usernameHint.style.color = '#166534';
                        } else {
                            usernameHint.textContent = 'That username is already taken.';
                            usernameHint.style.color = '#b91c1c';
                        }
                    })
                    .catch(function () { usernameHint.textContent = ''; });
            }, 300);
        });
    }

    /* Live password feedback. This is guidance only; PHP enforces the policy. */
    var password = document.getElementById('password');
    var confirm = document.getElementById('confirm_password');
    var strengthLabel = document.getElementById('password-strength-label');
    var strengthFill = document.getElementById('password-strength-fill');
    var checklist = document.getElementById('password-checklist');
    function updatePasswordFeedback() {
        if (!password || !confirm) return;
        var text = password.value;
        var rules = {
            length: text.length >= 8 && text.length <= 64,
            letter: /[A-Za-z\p{L}]/u.test(text),
            number: /\d/.test(text),
            match: confirm.value.length > 0 && confirm.value === text
        };
        Object.keys(rules).forEach(function (key) {
            var item = checklist && checklist.querySelector('[data-rule="' + key + '"]');
            if (item) item.classList.toggle('is-met', rules[key]);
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
        if (strengthLabel) strengthLabel.textContent = label;
        if (strengthFill) {
            strengthFill.style.width = (text ? score * 25 : 0) + '%';
            strengthFill.setAttribute('data-strength', text ? String(score) : '0');
        }
        password.setCustomValidity(text && !meetsCore ? 'Weak password cannot be submitted.' : '');
        confirm.setCustomValidity(confirm.value && confirm.value !== text ? 'The passwords do not match.' : '');
    }
    if (password && confirm) {
        password.addEventListener('input', updatePasswordFeedback);
        confirm.addEventListener('input', updatePasswordFeedback);
        updatePasswordFeedback();
    }

    /* Prevent duplicate security-question selections as the user chooses. */
    var questionSelects = Array.prototype.slice.call(form.querySelectorAll('select[name="questions[]"]'));
    function updateQuestionOptions() {
        var selected = questionSelects.map(function (select) { return select.value; });
        questionSelects.forEach(function (select) {
            Array.prototype.forEach.call(select.options, function (option) {
                if (!option.value) return;
                option.disabled = selected.indexOf(option.value) !== -1 && select.value !== option.value;
            });
        });
    }
    questionSelects.forEach(function (select) { select.addEventListener('change', updateQuestionOptions); });
    updateQuestionOptions();

    setStep(current, 'next');
    updateReview();
    form.querySelectorAll('input, select').forEach(function (field) {
        field.addEventListener('input', updateReview);
        field.addEventListener('change', updateReview);
    });
})();
