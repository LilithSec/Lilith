/*
 * The lookup popup: IP, domain, HTTPS and mail info, plus "Go to Event".
 *
 * The server renders what goes in it, from share/templates/lookup/. This only
 * checks the navbar inputs, fetches the result and puts it in the one popup.
 */
(function () {
  var IP_PATTERN   = /^[0-9a-fA-F:.]+$/;
  var NAME_PATTERN = /^[A-Za-z0-9._-]+$/;

  // Fetch rendered HTML. Rejects with the server's error for anything else.
  function getHTML(url) {
    return fetch(url).then(function (response) {
      if (response.ok) { return response.text(); }
      return response.json().then(function (data) { throw new Error(data.error); });
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    var modalEl = document.getElementById('lookup-modal');
    var modal   = new bootstrap.Modal(modalEl);
    var titleEl = modalEl.querySelector('.modal-title');
    var bodyEl  = modalEl.querySelector('.modal-body');
    var latest  = 0;

    function value(id) { return document.getElementById(id).value.trim(); }

    // Show a lookup. A slow answer to an earlier one is dropped.
    function show(title, path, params) {
      var request = ++latest;
      var query   = new URLSearchParams(Object.assign({ html: 1 }, params));
      titleEl.textContent = title;
      bodyEl.textContent  = 'Loading…';
      modal.show();
      getHTML('/api/' + path + '?' + query).then(function (html) {
        if (request !== latest) { return; }
        bodyEl.innerHTML = html;
        var neighborhoodEl = bodyEl.querySelector('[data-neighborhood]');
        if (neighborhoodEl) {
          getHTML('/api/shodan/neighborhood/' + encodeURIComponent(neighborhoodEl.dataset.neighborhood) + '?html=1')
            .then(function (neighborhood) { neighborhoodEl.innerHTML = neighborhood; })
            .catch(function () { /* extra detail, so a failure just leaves it out */ });
        }
      }).catch(function (error) {
        if (request === latest) { bodyEl.textContent = error.message || 'Error fetching data'; }
      });
    }

    function showIp(ip)         { show(ip, 'ipinfo/' + encodeURIComponent(ip)); }
    function showDomain(domain) { show(domain, 'domaininfo/' + encodeURIComponent(domain)); }

    // The "?" buttons, wherever and whenever they are put on a page.
    document.addEventListener('click', function (event) {
      var button = event.target.closest('.ip-info-btn, .domain-info-btn');
      if (!button) { return; }
      if (button.dataset.ip) { showIp(button.dataset.ip); } else { showDomain(button.dataset.domain); }
    });

    // Run a navbar lookup when its button is clicked or enter is pressed in its
    // input. checks is a list of [ is it okay, the error to show when not ].
    function onGo(buttonId, inputId, errorId, checks, go) {
      var button = document.getElementById(buttonId);
      button.addEventListener('click', function () {
        var failed  = checks().find(function (check) { return !check[0]; });
        var errorEl = document.getElementById(errorId);
        errorEl.style.display = failed ? '' : 'none';
        if (failed) { errorEl.textContent = failed[1]; } else { go(); }
      });
      if (inputId) {
        document.getElementById(inputId).addEventListener('keydown', function (event) {
          if (event.key === 'Enter') { button.click(); }
        });
      }
    }

    function domainCheck() { return [NAME_PATTERN.test(value('nav-domain-input')), 'Please enter a valid domain.']; }

    onGo('lookup-go-btn', 'lookup-id', 'lookup-error', function () {
      return [[value('lookup-id') !== '', 'Please enter a valid value.']];
    }, function () {
      var table = value('lookup-table'), id = value('lookup-id');
      window.location.href = /^\d+$/.test(id)
        ? '/event/' + encodeURIComponent(table) + '/' + id
        : '/search?' + new URLSearchParams({ search: 1, table: table, event_id: id });
    });

    onGo('nav-ip-go-btn', 'nav-ip-input', 'nav-ip-error', function () {
      return [[IP_PATTERN.test(value('nav-ip-input')), 'Please enter a valid IP.']];
    }, function () { showIp(value('nav-ip-input')); });

    onGo('nav-domain-go-btn', 'nav-domain-input', 'nav-domain-error', function () { return [domainCheck()]; },
      function () { showDomain(value('nav-domain-input')); });

    onGo('nav-https-btn', null, 'nav-domain-error', function () {
      var port = value('nav-https-port') || '443';
      return [domainCheck(), [/^\d+$/.test(port) && +port >= 1 && +port <= 65535, 'Please enter a valid port.']];
    }, function () {
      var domain = value('nav-domain-input'), port = value('nav-https-port') || '443';
      show('HTTPS — ' + domain + ':' + port, 'httpsinfo/' + encodeURIComponent(domain), { port: port });
    });

    onGo('nav-mail-btn', null, 'nav-domain-error', function () {
      var ip = value('nav-mail-ip'), selector = value('nav-mail-selector');
      return [
        domainCheck(),
        [ip === '' || IP_PATTERN.test(ip), 'Please enter a valid IP for the SPF eval, or leave it blank.'],
        [selector === '' || NAME_PATTERN.test(selector), 'Please enter a valid DKIM selector, or leave it blank to probe.']
      ];
    }, function () {
      var domain = value('nav-domain-input');
      show('Mail Info — ' + domain, 'mailinfo/' + encodeURIComponent(domain),
        { ip: value('nav-mail-ip'), selector: value('nav-mail-selector') });
    });
  });
})();
