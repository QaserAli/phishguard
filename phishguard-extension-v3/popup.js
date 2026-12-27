/* PhishGuard popup.js v3.1 — 3-tier verdict + site check.
 * ML backend check requires login (options page); logged out, the
 * popup shows a login prompt and results come from the offline
 * heuristic only. A 401 clears the token (detector.js) and the
 * result comes back authStatus:'session_expired'.
 * Manual Scan now goes through the background worker (SCAN_URL) so the
 * v3 SITE check runs as well as the URL check. The popup still shows
 * the cached auto-scan result immediately on open.
 */
(function () {
  'use strict';

  var urlEl = document.getElementById('url');
  var protocolEl = document.getElementById('protocol');
  var scanButton = document.getElementById('scanButton');
  var resultEl = document.getElementById('result');
  var predictionEl = document.getElementById('prediction');
  var probabilityEl = document.getElementById('probability');
  var progressBar = document.getElementById('progressBar');
  var statusIcon = document.getElementById('result-icon');
  var statusDescription = document.getElementById('statusDescription');
  var riskBadge = document.getElementById('riskBadge');
  var indicatorsEl = document.getElementById('indicators');
  var scanTimeEl = document.getElementById('scanTime');
  var decisionSourceEl = document.getElementById('decisionSource');
  var errorEl = document.getElementById('error');
  var offlineNoteEl = document.getElementById('offlineNote');
  var apiStatusEl = document.getElementById('apiStatus');
  var apiDot = document.getElementById('apiDot');
  var loginPromptEl = document.getElementById('loginPrompt');
  var accountLineEl = document.getElementById('accountLine');

  var currentUrl = '';
  var currentTabId = null;

  var VERDICT_UI = {
    Safe: {
      title: 'Looks Safe', icon: '✓',
      description: 'No strong phishing signals were found for this URL. It still pays to check the address before signing in.',
      badge: 'SAFE', badgeClass: 'safe'
    },
    Suspicious: {
      title: 'Suspicious — Check Carefully', icon: '!',
      description: 'This URL has several warning signs. Do not enter passwords or payment details unless you are sure it is the real site.',
      badge: 'SUSPICIOUS', badgeClass: 'suspicious'
    },
    Phishing: {
      title: 'Phishing Detected', icon: '!',
      description: 'This URL looks like a phishing site. Do not enter personal information here.',
      badge: 'PHISHING', badgeClass: 'phishing'
    }
  };

  function setApiStatus(connected, source) {
    if (connected) {
      apiStatusEl.textContent = 'ML BACKEND CONNECTED';
      apiDot.style.background = '#1f9d63';
      apiDot.style.boxShadow = '0 0 9px #1f9d63';
    } else if (source === 'logged_out' || source === 'session_expired') {
      apiStatusEl.textContent = 'OFFLINE — LOG IN FOR ML CHECK';
      apiDot.style.background = '#f59e0b';
      apiDot.style.boxShadow = '0 0 9px #f59e0b';
    } else if (source === 'local' || source === 'offline') {
      apiStatusEl.textContent = 'OFFLINE — LOCAL CHECK';
      apiDot.style.background = '#f59e0b';
      apiDot.style.boxShadow = '0 0 9px #f59e0b';
    } else {
      apiStatusEl.textContent = 'CHECKING…';
      apiDot.style.background = '#0b2a5b';
      apiDot.style.boxShadow = 'none';
    }
  }

  function showLoginPrompt(show, expired) {
    if (show) {
      loginPromptEl.querySelector('p').innerHTML = expired
        ? '<b>Session expired — log in again for the ML check.</b> Right now PhishGuard is using its offline heuristic only.'
        : '<b>Log in for the ML check.</b> Right now PhishGuard is using its offline heuristic only.';
      loginPromptEl.classList.remove('hidden');
      accountLineEl.classList.add('hidden');
    } else {
      loginPromptEl.classList.add('hidden');
    }
  }

  function refreshAccountLine() {
    return PhishGuard.getAuth().then(function (auth) {
      if (auth.token) {
        showLoginPrompt(false);
        accountLineEl.textContent = 'ML check ON — logged in as ' + (auth.email || 'your account');
        accountLineEl.classList.remove('hidden');
        setApiStatus(true);
      } else {
        showLoginPrompt(true, false);
        setApiStatus(false, 'logged_out');
      }
      return auth;
    });
  }

  function renderResult(result) {
    var ui = VERDICT_UI[result.verdict] || VERDICT_UI.Safe;
    var probability = Math.max(0, Math.min(100, Math.round(result.probability * 100)));

    predictionEl.textContent = ui.title;
    statusIcon.textContent = ui.icon;
    statusDescription.textContent = ui.description;
    probabilityEl.textContent = probability + '%';
    progressBar.style.width = probability + '%';
    progressBar.style.background =
      result.verdict === 'Phishing' ? '#d92b3a' :
      result.verdict === 'Suspicious' ? '#f59e0b' : '#1f9d63';
    riskBadge.textContent = ui.badge;

    resultEl.className = 'result ' + result.verdict.toLowerCase();
    statusIcon.className = 'result-icon ' + result.verdict.toLowerCase();

    indicatorsEl.replaceChildren();
    var indicators = Array.isArray(result.indicators) ? result.indicators : [];
    if (!indicators.length) indicators = ['No indicators were returned.'];
    indicators.forEach(function (text) {
      var item = document.createElement('li');
      item.textContent = text;
      indicatorsEl.appendChild(item);
    });

    decisionSourceEl.textContent =
      'Source: ' + (result.decision_source || result.source || 'unknown') +
      ' · ' + (result.model_version || '');
    scanTimeEl.textContent = result.scannedAt
      ? new Date(result.scannedAt).toLocaleTimeString()
      : new Date().toLocaleTimeString();

    if (result.authStatus === 'logged_out' || result.authStatus === 'session_expired') {
      var expired = result.authStatus === 'session_expired';
      offlineNoteEl.textContent = expired
        ? 'Your session expired, so this result is from the offline heuristic, not the ML model. Log in again for the ML check.'
        : 'You are not logged in, so this result is from the offline heuristic, not the ML model. Log in for the ML check.';
      offlineNoteEl.classList.remove('hidden');
      setApiStatus(false, result.authStatus);
      showLoginPrompt(true, expired);
    } else if (result.source === 'local' || result.backendAvailable === false) {
      offlineNoteEl.textContent =
        'Backend is unreachable — this result is from the built-in local check, not the ML model. ' +
        'Check your connection (or the API URL in Settings) for the full model verdict.';
      offlineNoteEl.classList.remove('hidden');
      setApiStatus(false, 'local');
    } else if (result.source === 'trusted') {
      offlineNoteEl.textContent = '';
      offlineNoteEl.classList.add('hidden');
      refreshAccountLine(); // trusted verdict needs no backend; show real auth state
    } else {
      offlineNoteEl.textContent = '';
      offlineNoteEl.classList.add('hidden');
      setApiStatus(true);
    }

    resultEl.classList.remove('hidden');
  }

  function loadCurrentTab() {
    return chrome.tabs.query({ active: true, currentWindow: true }).then(function (tabs) {
      var tab = tabs && tabs[0];
      currentTabId = tab ? tab.id : null;
      currentUrl = tab ? (tab.url || '') : '';
      urlEl.textContent = currentUrl || 'No website URL available';

      var supported = currentUrl.indexOf('http://') === 0 || currentUrl.indexOf('https://') === 0;
      scanButton.disabled = !supported;
      if (supported) {
        protocolEl.textContent = currentUrl.indexOf('https://') === 0 ? 'HTTPS' : 'HTTP';
      } else {
        protocolEl.textContent = 'UNSUPPORTED';
        errorEl.textContent = 'Chrome internal pages cannot be scanned.';
      }

      // Show the background worker's cached auto-scan result immediately.
      if (supported) {
        chrome.runtime.sendMessage({ type: 'GET_CACHED', url: currentUrl }, function (response) {
          if (response && response.result) renderResult(response.result);
        });
      }
    });
  }

  function runScan() {
    if (!currentUrl) return;
    resultEl.classList.add('hidden');
    errorEl.textContent = '';
    offlineNoteEl.textContent = '';
    offlineNoteEl.classList.add('hidden');
    scanButton.disabled = true;
    scanButton.innerHTML = '<span>◌</span><span>Analyzing website…</span>';
    setApiStatus(null);

    // v3: scan through the background worker so the SITE check runs too
    // (URL score + page-content signals). Falls back to a URL-only scan
    // if the worker does not answer.
    function renderDone(result) {
      if (result) renderResult(result);
    }
    chrome.runtime.sendMessage(
      { type: 'SCAN_URL', url: currentUrl, tabId: currentTabId },
      function (response) {
        if (response && response.result) {
          renderDone(response.result);
          finishScan();
        } else {
          PhishGuard.analyzeUrl(currentUrl).then(renderDone).catch(function (err) {
            errorEl.textContent = 'Scan failed: ' + (err && err.message ? err.message : err);
          }).finally(finishScan);
        }
      }
    );
    function finishScan() {
      scanButton.disabled = false;
      scanButton.innerHTML = '<span>⌕</span><span>Scan Again</span><span class="button-arrow">→</span>';
    }
  }

  scanButton.addEventListener('click', runScan);

  document.getElementById('optionsLink').addEventListener('click', function (event) {
    event.preventDefault();
    chrome.runtime.openOptionsPage();
  });

  document.getElementById('loginButton').addEventListener('click', function () {
    chrome.runtime.openOptionsPage(); // login lives on the options page
  });

  refreshAccountLine();
  loadCurrentTab();
})();
