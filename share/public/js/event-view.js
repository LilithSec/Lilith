/*
 * The /event/<table>/<id> view: the download buttons, the Virani PCAP controls,
 * the CAPE detonation results panel, and the escalation history plus its
 * Escalate modal.
 *
 * Everything here is optional -- the PCAP controls need a Virani remote, the
 * CAPE panel a results endpoint, the escalation parts escalation_enable -- so
 * each section guards on its own anchor and simply does nothing when the
 * server did not render it.
 *
 * The page publishes window.LilithEvent.{table,id}, the event this view is of.
 *
 * Requires lilith-util.js and lilith-virani.js.
 */
(function () {
var EVENT = window.LilithEvent || {};
document.addEventListener('DOMContentLoaded', function() {
  var util = window.LilithUtil;

  document.querySelectorAll('.http-body-dl').forEach(function(btn) {
    btn.addEventListener('click', function() {
      util.downloadBase64(this.dataset.body, this.dataset.filename, this.dataset.type);
    });
  });

  var payloadBtn = document.getElementById('download-payload-btn');
  if (payloadBtn) {
    payloadBtn.addEventListener('click', function() {
      util.downloadBase64(this.dataset.payload, this.dataset.filename, 'application/octet-stream');
    });
  }

  var dlBtn = document.getElementById('download-json-btn');
  if (dlBtn) {
    dlBtn.addEventListener('click', function() {
      var json = document.querySelector('#raw-json-panel pre').textContent;
      util.downloadBlob(json, 'event-' + EVENT.table + '-' + EVENT.id + '.json', 'application/json');
    });
  }

  // PCAP download controls
  (function() {
    var box = document.getElementById('pcap-controls');
    if (!box) { return; }
    var remoteEl = document.getElementById('pcap-remote');
    var setEl    = document.getElementById('pcap-set');

    // Set list comes from the shared loader in the layout.
    window.loadViraniSets(setEl, remoteEl.value);
    if (remoteEl.tagName === 'SELECT') {
      remoteEl.addEventListener('change', function() { window.loadViraniSets(setEl, this.value); });
    }

    // Download: fetch from the remote (streamed by the server).
    document.getElementById('pcap-dl').addEventListener('click', function() {
      var url = '/event/' + encodeURIComponent(box.dataset.table) + '/' + encodeURIComponent(box.dataset.id)
              + '/pcap?remote=' + encodeURIComponent(remoteEl.value)
              + '&set=' + encodeURIComponent(setEl.value);
      window.location.href = url;
    });

    // Local command: show the virani invocation to run on the box with the PCAPs.
    var reveal = document.getElementById('pcap-local-cmd');
    var cmdEl  = document.getElementById('pcap-cmd');
    document.getElementById('pcap-local').addEventListener('click', function(event) {
      event.preventDefault();
      var set = setEl.value;
      var cmd = 'virani -s ' + box.dataset.start + ' -e ' + box.dataset.end
              + (set ? ' --set ' + set : '')
              + ' -w event-' + box.dataset.id + '.pcap'
              + " -f '" + box.dataset.filter + "'";
      cmdEl.textContent = cmd;
      bootstrap.Collapse.getOrCreateInstance(reveal).show();
    });
    document.getElementById('pcap-copy').addEventListener('click', function() {
      if (navigator.clipboard) { navigator.clipboard.writeText(cmdEl.textContent); }
    });
    document.getElementById('pcap-cmd-close').addEventListener('click', function() {
      bootstrap.Collapse.getOrCreateInstance(reveal).hide();
    });
  })();
});

// Fill in one of the cards the server renders separately. Its body is
// <prefix>-body and the note in its header, which the HTML has in data-status,
// is <prefix>-status.
function loadCard(prefix, url) {
  var bodyEl = document.getElementById(prefix + '-body');
  window.LilithUtil.fetchHTML(url + '?html=1')
    .then(function(html) {
      bodyEl.innerHTML = html;
      document.getElementById(prefix + '-status').textContent = bodyEl.querySelector('[data-status]').dataset.status;
    })
    .catch(function(err) {
      bodyEl.innerHTML = '<span class="text-warning small"></span>';
      bodyEl.firstChild.textContent = err.message || 'Failed to load';
    });
}

document.addEventListener('DOMContentLoaded', function() {
  var cardEl = document.getElementById('cape-results');
  if (!cardEl) { return; }
  loadCard('cape-results', '/event/cape/' + encodeURIComponent(EVENT.id) + '/cape_results');

  // The report is several megabytes, so it is only fetched once it is asked for.
  cardEl.addEventListener('click', function(event) {
    if (event.target.id !== 'cape-report-btn') { return; }
    var reportEl = document.getElementById('cape-report');
    var frame    = reportEl.querySelector('iframe');
    if (!frame.src) { frame.src = frame.dataset.src; }
    var show = reportEl.style.display === 'none';
    reportEl.style.display = show ? '' : 'none';
    event.target.textContent = show ? 'Hide report' : 'Show report';
  });
});

document.addEventListener('DOMContentLoaded', function() {
  var util = window.LilithUtil;
  if (!document.getElementById('esc-history-body')) { return; }

  function loadHistory() {
    loadCard('esc-history', '/api/escalation/history/' + encodeURIComponent(EVENT.table) + '/' + encodeURIComponent(EVENT.id));
  }
  loadHistory();

  // Escalate modal — target list is fetched when the modal opens so it is
  // always current.
  var modalEl = document.getElementById('escalate-modal');
  modalEl.addEventListener('show.bs.modal', function() {
    var box = document.getElementById('esc-targets');
    document.getElementById('esc-error').style.display   = 'none';
    document.getElementById('esc-results').style.display = 'none';
    box.innerHTML = '<span class="text-muted small">Loading…</span>';
    util.getJSON('/api/escalation/targets')
      .then(function(data) {
        var targets = (data.targets || []).filter(function(target) { return target.enabled; });
        box.innerHTML = '';
        if (!targets.length) {
          box.innerHTML = '<span class="text-muted small">No enabled escalation targets configured.'
            + ' Add one on the <a href="/escalation" class="text-danger">Escalation</a> page.</span>';
          return;
        }
        targets.forEach(function(target) {
          var wrap = document.createElement('div');
          wrap.className = 'form-check';
          var input = document.createElement('input');
          input.className = 'form-check-input esc-target-check';
          input.type = 'checkbox';
          input.value = target.id;
          input.id = 'esc-target-' + target.id;
          var label = document.createElement('label');
          label.className = 'form-check-label small';
          label.htmlFor = input.id;
          label.textContent = target.name + ' (' + target.type + ')' + (target.description ? ' — ' + target.description : '');
          wrap.appendChild(input);
          wrap.appendChild(label);
          box.appendChild(wrap);
        });
      })
      .catch(function(err) {
        // built as a node, not markup -- the message is whatever threw
        box.textContent = '';
        var failed = document.createElement('span');
        failed.className = 'text-warning small';
        failed.textContent = err.message || 'Failed to load targets';
        box.appendChild(failed);
      });
  });

  document.getElementById('esc-send-btn').addEventListener('click', function() {
    var errEl     = document.getElementById('esc-error');
    var resultsEl = document.getElementById('esc-results');
    errEl.style.display = 'none';
    var ids = [];
    document.querySelectorAll('.esc-target-check:checked').forEach(function(checkbox) { ids.push(checkbox.value); });
    if (!ids.length) {
      errEl.textContent = 'Select at least one target.';
      errEl.style.display = '';
      return;
    }
    var btn = this;
    btn.disabled = true;
    util.fetchHTML('/api/escalation/escalate?html=1', util.jsonPost({
      table:        EVENT.table,
      id:           EVENT.id,
      target_ids:   ids,
      note:         document.getElementById('esc-note').value,
      requested_by: document.getElementById('esc-requested-by').value
    }))
      .then(function(html) {
        btn.disabled = false;
        resultsEl.innerHTML = html;
        resultsEl.style.display = '';
        loadHistory();
      })
      .catch(function(err) {
        btn.disabled = false;
        errEl.textContent = err.message || 'escalation failed';
        errEl.style.display = '';
      });
  });
});

})();
