/* PhishGuard options.js — Settings page.
 * Editable API URL, auto-scan toggle, verdict thresholds, trusted
 * domains list (read-only — changing it needs a code review, because
 * a wrong entry can whitelist a phishing site), and a Test connection
 * button that really calls the API.
 */
(function () {
  'use strict';

  var apiUrlEl = document.getElementById('apiUrl');
  var autoScanEl = document.getElementById('autoScan');
  var alarmSoundEl = document.getElementById('alarmSound');
  var showSafePopupEl = document.getElementById('showSafePopup');
  var showSuspiciousPopupEl = document.getElementById('showSuspiciousPopup');
  var safeEl = document.getElementById('safeThreshold');
  var phishingEl = document.getElementById('phishingThreshold');
  var statusEl = document.getElementById('status');
  var testResultEl = document.getElementById('testResult');
  var trustedListEl = document.getElementById('trustedList');

  function showStatus(message, ok) {
    statusEl.textContent = message;
    statusEl.className = ok ? 'ok' : 'bad';
  }

  function load() {
    PhishGuard.getSettings().then(function (settings) {
      apiUrlEl.value = settings.apiUrl;
      autoScanEl.checked = settings.autoScan;
      alarmSoundEl.checked = settings.alarmSound !== false;
      showSafePopupEl.checked = settings.showSafePopup !== false;
      showSuspiciousPopupEl.checked = settings.showSuspiciousPopup !== false;
      safeEl.value = settings.safeThreshold;
      phishingEl.value = settings.phishingThreshold;
    });
    trustedListEl.replaceChildren();
    PhishGuard.TRUSTED_DOMAINS.forEach(function (domain) {
      var li = document.createElement('li');
      li.textContent = domain;
      trustedListEl.appendChild(li);
    });
  }

  document.getElementById('saveBtn').addEventListener('click', function () {
    var apiUrl = apiUrlEl.value.trim() || PhishGuard.DEFAULT_API_URL;
    var safe = parseFloat(safeEl.value);
    var phishing = parseFloat(phishingEl.value);
    if (!apiUrl.match(/^https?:\/\//)) {
      showStatus('API URL must start with http:// or https://', false);
      return;
    }
    if (isNaN(safe) || isNaN(phishing) || safe < 0 || phishing > 1 || safe >= phishing) {
      showStatus('Thresholds must be numbers between 0 and 1, with Safe below Phishing.', false);
      return;
    }
    chrome.storage.sync.set({
      apiUrl: apiUrl,
      autoScan: autoScanEl.checked,
      alarmSound: alarmSoundEl.checked,
      showSafePopup: showSafePopupEl.checked,
      showSuspiciousPopup: showSuspiciousPopupEl.checked,
      safeThreshold: safe,
      phishingThreshold: phishing
    }, function () {
      showStatus('Settings saved.', true);
    });
  });

  document.getElementById('testBtn').addEventListener('click', function () {
    var apiUrl = apiUrlEl.value.trim() || PhishGuard.DEFAULT_API_URL;
    testResultEl.textContent = 'Testing…';
    testResultEl.className = '';
    PhishGuard.testBackend(apiUrl).then(function (result) {
      if (result.ok) {
        testResultEl.textContent = 'Connected — the backend answered a test scan.';
        testResultEl.className = 'ok';
      } else {
        testResultEl.textContent = 'Offline — could not reach the backend (' + result.error + '). ' +
          'The extension will still work using its local check.';
        testResultEl.className = 'bad';
      }
    });
  });

  document.getElementById('clearCacheBtn').addEventListener('click', function () {
    chrome.runtime.sendMessage({ type: 'CLEAR_CACHE' }, function () {
      showStatus('Scan cache cleared.', true);
    });
  });

  load();
})();
