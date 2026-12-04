/* public/assets/js/admin-dashboard.js
   Read-only auto-refresh (60s) and safe DOM rendering (textContent only, no innerHTML). */
(function () {
    'use strict';

    var filterForm = document.getElementById('admin-filter-form');
    if (!filterForm) return;

    function el(tag, text, className) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function drawChart(hourly) {
        var canvas = document.getElementById('hourly-chart');
        if (!canvas || !canvas.getContext) return;
        var ctx = canvas.getContext('2d');
        var w = canvas.width;
        var h = canvas.height;
        ctx.clearRect(0, 0, w, h);

        var max = 1;
        hourly.forEach(function (item) {
            if (item.count > max) max = item.count;
        });

        var padL = 32, padB = 26, padT = 14, padR = 10;
        var plotW = w - padL - padR;
        var plotH = h - padT - padB;
        var barW = Math.max(8, Math.floor(plotW / Math.max(1, hourly.length)) - 4);

        ctx.strokeStyle = '#cbd5e1';
        ctx.beginPath();
        ctx.moveTo(padL, padT);
        ctx.lineTo(padL, h - padB);
        ctx.lineTo(w - padR, h - padB);
        ctx.stroke();

        hourly.forEach(function (item, idx) {
            var x = padL + idx * (plotW / hourly.length) + 2;
            var barH = Math.round((item.count / max) * plotH);
            var y = (h - padB) - barH;
            ctx.fillStyle = item.count >= 5 ? '#b91c1c' : '#1e3a5f';
            ctx.fillRect(x, y, barW, barH);

            if (idx % 4 === 0) {
                ctx.fillStyle = '#475569';
                ctx.font = '10px sans-serif';
                ctx.fillText(item.label, x, h - 8);
            }
        });
    }

    function render(data) {
        var s = data.summary || {};
        document.getElementById('stat-login-success').textContent = String(s.login_success || 0);
        document.getElementById('stat-login-failed').textContent = String(s.login_failed || 0);
        document.getElementById('stat-locked-now').textContent = String(s.locked_now || 0);
        document.getElementById('stat-ips-blocked').textContent = String(s.ips_blocked || 0);
        document.getElementById('stat-otps').textContent = (s.otp_sent || 0) + ' / ' + (s.otp_failed || 0);
        document.getElementById('stat-alerts').textContent = String(s.alerts_sent || 0);

        drawChart(data.hourly || []);

        var ipBody = document.getElementById('top-ips-body');
        ipBody.innerHTML = '';
        var ips = data.top_ips || [];
        if (!ips.length) {
            var r = el('tr');
            var td = el('td', 'No failed attempts in the last 24h.', 'muted');
            td.colSpan = 3;
            r.appendChild(td);
            ipBody.appendChild(r);
        } else {
            ips.forEach(function (item) {
                var tr = el('tr');
                tr.appendChild(el('td', item.ip_address));
                tr.appendChild(el('td', item.failures));
                var statusTd = el('td');
                statusTd.appendChild(el('span', item.blocked ? 'BLOCKED' : '—', item.blocked ? 'badge-danger' : 'muted'));
                tr.appendChild(statusTd);
                ipBody.appendChild(tr);
            });
        }

        var flagsList = document.getElementById('flags-list');
        flagsList.innerHTML = '';
        var flags = data.flags || [];
        if (!flags.length) {
            flagsList.appendChild(el('li', 'No flags recorded yet. Run php scripts/monitor.php.', 'muted'));
        } else {
            flags.forEach(function (f) {
                var li = el('li', '', 'flag-item');
                li.appendChild(el('span', '[' + f.severity + '] ' + f.pattern_type, 'flag-badge sev-' + String(f.severity || '').toLowerCase()));
                li.appendChild(el('strong', ' ' + f.target + ' — '));
                li.appendChild(el('span', f.details));
                flagsList.appendChild(li);
            });
        }

        var evBody = document.getElementById('events-body');
        evBody.innerHTML = '';
        var events = data.events || [];
        if (!events.length) {
            var er = el('tr');
            var etd = el('td', 'No events match the selected filters.', 'muted');
            etd.colSpan = 6;
            er.appendChild(etd);
            evBody.appendChild(er);
        } else {
            events.forEach(function (ev) {
                var tr = el('tr');
                tr.appendChild(el('td', ev.created_at));
                var typeTd = el('td');
                typeTd.appendChild(el('span', ev.event_type, 'event-pill'));
                tr.appendChild(typeTd);
                tr.appendChild(el('td', ev.username_typed || ev.id_number || '—'));
                tr.appendChild(el('td', ev.ip_address));
                tr.appendChild(el('td', (ev.user_agent || '—').slice(0, 60)));
                tr.appendChild(el('td', ev.details || '—'));
                evBody.appendChild(tr);
            });
        }
    }

    function fetchDashboard() {
        var params = new URLSearchParams(new FormData(filterForm));
        fetch('admin_dashboard_data.php?' + params.toString(), { credentials: 'same-origin' })
            .then(function (r) {
                if (!r.ok) throw new Error('Unauthorized');
                return r.json();
            })
            .then(render)
            .catch(function () {});
    }

    filterForm.addEventListener('submit', function (e) {
        e.preventDefault();
        fetchDashboard();
    });

    fetchDashboard();
    setInterval(fetchDashboard, 60000);
})();
