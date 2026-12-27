/* PhishGuard options.js — Settings + account login page.
 *
 * Login: email + password + one-click "I'm not a robot". Clicking the
 * box fetches GET /captcha and solves the proof-of-work in the
 * browser (prefix = hex SHA-256(challenge); nonce makes
 * SHA-256(prefix + ':' + nonce) have `difficulty` leading zero bits —
 * detector.js solveProofOfWork, matching the website/captcha.py) —
 * spinner, then a green tick, no typing. The tick is never shown
 * before 900 ms so the challenge is at least 0.8 s old (server rule)
 * by the time /auth/login is submitted. Token + email are stored in
 * chrome.storage.local by detector.js; the password is never stored.
 *
 * Also: editable API URL, auto-scan/sound/popup toggles, verdict
 * thresholds, trusted domains (read-only), Test connection.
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

  var loggedOutView = document.getElementById('loggedOutView');
  var loggedInView = document.getElementById('loggedInView');
  var accountLineEl = document.getElementById('accountLine');
  var loginEmailEl = document.getElementById('loginEmail');
  var loginPasswordEl = document.getElementById('loginPassword');
  var loginBtn = document.getElementById('loginBtn');
  var logoutBtn = document.getElementById('logoutBtn');
  var loginStatusEl = document.getElementById('loginStatus');
  var robotBox = document.getElementById('robotBox');
  var robotTick = document.getElementById('robotTick');
  var robotNote = document.getElementById('robotNote');

  var MIN_CHALLENGE_AGE_MS = 900; // server minimum is 0.8 s
  var captcha = null; // { id, answer, fetchedAt, expiresTimer }
  var captchaBusy = false;

  function showStatus(message, ok) {
    statusEl.textContent = message;
    statusEl.className = ok ? 'ok' : 'bad';
  }

  function showLoginStatus(message, ok) {
    loginStatusEl.textContent = message;
    loginStatusEl.className = ok ? 'ok' : 'bad';
  }

  function currentApiUrl() {
    return apiUrlEl.value.trim() || PhishGuard.DEFAULT_API_URL;
  }

  function clearScanCache() {
    // Fresh login/logout must not keep serving verdicts cached under
    // the old auth state (offline results after login, ML results
    // after logout). Background preserves the token itself.
    try { chrome.runtime.sendMessage({ type: 'CLEAR_CACHE' }, function () {}); } catch (e) {}
  }

  /* ------------------------- captcha (PoW) ------------------------- */
  function resetCaptcha(note) {
    if (captcha && captcha.expiresTimer) clearTimeout(captcha.expiresTimer);
    captcha = null;
    captchaBusy = false;
    robotBox.classList.remove('done');
    robotBox.setAttribute('aria-checked', 'false');
    robotTick.replaceChildren();
    robotNote.textContent = note || 'One click — no typing, no puzzles.';
  }

  function solveCaptcha() {
    if (captchaBusy || captcha) return;
    captchaBusy = true;
    robotTick.replaceChildren();
    var spinner = document.createElement('div');
    spinner.className = 'spinner';
    robotTick.appendChild(spinner);
    robotNote.textContent = 'Checking…';
    showLoginStatus('', true);

    var fetchedAt = Date.now();
    PhishGuard.fetchCaptcha(currentApiUrl()).then(function (data) {
      fetchedAt = Date.now();
      if (!data || !data.captcha_id || !data.challenge) {
        throw new Error('The server sent an invalid captcha. Please try again.');
      }
      return PhishGuard.solveProofOfWork(String(data.challenge), data.difficulty | 0)
        .then(function (answer) { return { data: data, answer: answer }; });
    }).then(function (solved) {
      // Spinner for at least 900 ms: guarantees the server's 0.8 s
      // minimum challenge age before any login submit can happen.
      var wait = Math.max(0, MIN_CHALLENGE_AGE_MS - (Date.now() - fetchedAt));
      return new Promise(function (resolve) { setTimeout(resolve, wait); })
        .then(function () { return solved; });
    }).then(function (solved) {
      captchaBusy = false;
      captcha = { id: solved.data.captcha_id, answer: solved.answer, fetchedAt: fetchedAt };
      robotBox.classList.add('done');
      robotBox.setAttribute('aria-checked', 'true');
      robotTick.textContent = '✓';
      robotNote.textContent = 'Verified — now click Log in.';
      var expiresIn = Number(solved.data.expires_in);
      if (expiresIn > 0) {
        captcha.expiresTimer = setTimeout(function () {
          resetCaptcha('Verification expired — please tick the box again.');
        }, Math.max(1000, expiresIn * 1000 - 2000));
      }
    }).catch(function (err) {
      resetCaptcha('Could not verify — click to try again.');
      showLoginStatus('Captcha failed: ' + (err && err.message ? err.message : err) +
        ' Check your connection and try again.', false);
    });
  }

  robotBox.addEventListener('click', solveCaptcha);
  robotBox.addEventListener('keydown', function (event) {
    if (event.key === ' ' || event.key === 'Enter') {
      event.preventDefault();
      solveCaptcha();
    }
  });

  /* --------------------------- account ----------------------------- */
  function renderAccount(auth) {
    if (auth && auth.token) {
      loggedOutView.classList.add('hidden');
      loggedInView.classList.remove('hidden');
      var user = auth.user || {};
      accountLineEl.replaceChildren();
      var line = document.createElement('span');
      line.textContent = 'Logged in as ';
      var email = document.createElement('b');
      email.textContent = auth.email || user.email || 'your account';
      accountLineEl.appendChild(line);
      accountLineEl.appendChild(email);
      if (user.plan) {
        accountLineEl.appendChild(document.createTextNode('  '));
        var badge = document.createElement('span');
        badge.className = 'plan-badge';
        badge.textContent = String(user.plan).toUpperCase();
        accountLineEl.appendChild(badge);
      }
      var balance = user.token_balance != null ? user.token_balance
        : (user.tokens != null ? user.tokens : user.balance);
      if (balance != null) {
        var bal = document.createElement('div');
        bal.textContent = 'Token balance: ' + balance;
        accountLineEl.appendChild(bal);
      }
    } else {
      loggedInView.classList.add('hidden');
      loggedOutView.classList.remove('hidden');
    }
  }

  loginBtn.addEventListener('click', function () {
    var email = loginEmailEl.value.trim();
    var password = loginPasswordEl.value;
    if (!email || email.indexOf('@') === -1) {
      showLoginStatus('Enter your account email address.', false);
      loginEmailEl.focus();
      return;
    }
    if (!password) {
      showLoginStatus('Enter your password.', false);
      loginPasswordEl.focus();
      return;
    }
    if (!captcha) {
      showLoginStatus('Tick "I\'m not a robot" first — it takes one click.', false);
      return;
    }
    loginBtn.disabled = true;
    loginBtn.textContent = 'Logging in…';
    showLoginStatus('', true);
    var ageWait = Math.max(0, MIN_CHALLENGE_AGE_MS - (Date.now() - captcha.fetchedAt));
    new Promise(function (resolve) { setTimeout(resolve, ageWait); }).then(function () {
      return PhishGuard.login(currentApiUrl(), email, password, captcha.id, captcha.answer);
    }).then(function (auth) {
      loginPasswordEl.value = '';
      resetCaptcha();
      clearScanCache();
      renderAccount(auth);
      showLoginStatus('Logged in — the ML backend check is now ON.', true);
    }).catch(function (err) {
      // Captchas are single-use: always require a fresh tick after a
      // failed attempt, whatever the reason.
      resetCaptcha('Tick the box again to retry.');
      var message = err && err.message ? err.message : String(err);
      if (err && (err.status === 401 || err.status === 403)) {
        message = 'Login failed — check your email and password. (' + message + ')';
      } else if (!err || !err.status) {
        message = 'Could not reach the PhishGuard server — check your connection and try again. (' + message + ')';
      } else {
        message = 'Login failed: ' + message;
      }
      showLoginStatus(message, false);
    }).finally(function () {
      loginBtn.disabled = false;
      loginBtn.textContent = 'Log in';
    });
  });

  loginPasswordEl.addEventListener('keydown', function (event) {
    if (event.key === 'Enter') loginBtn.click();
  });

  logoutBtn.addEventListener('click', function () {
    logoutBtn.disabled = true;
    PhishGuard.logout(currentApiUrl()).then(function () {
      clearScanCache();
      renderAccount(null);
      showLoginStatus('Logged out. PhishGuard is using the offline check until you log in again.', true);
    }).finally(function () { logoutBtn.disabled = false; });
  });

  /* --------------------------- settings ---------------------------- */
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
    PhishGuard.getAuth().then(renderAccount);
    trustedListEl.replaceChildren();
    PhishGuard.TRUSTED_DOMAINS.forEach(function (domain) {
      var li = document.createElement('li');
      li.textContent = domain;
      trustedListEl.appendChild(li);
    });
  }

  document.getElementById('saveBtn').addEventListener('click', function () {
    var apiUrl = currentApiUrl();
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
    testResultEl.textContent = 'Testing…';
    testResultEl.className = '';
    PhishGuard.testBackend(currentApiUrl()).then(function (result) {
      if (result.ok) {
        testResultEl.textContent = 'Connected — the ML backend answered a test scan (you are logged in).';
        testResultEl.className = 'ok';
      } else if (/not logged in/i.test(result.error || '')) {
        testResultEl.textContent = 'Log in above first — the ML backend check requires your account. ' +
          'Until then the extension uses its offline local check.';
        testResultEl.className = 'bad';
      } else {
        testResultEl.textContent = 'Offline — could not reach the backend (' + result.error + '). ' +
          'The extension will still work using its local check.';
        testResultEl.className = 'bad';
      }
    });
  });

  document.getElementById('clearCacheBtn').addEventListener('click', function () {
    chrome.runtime.sendMessage({ type: 'CLEAR_CACHE' }, function () {
      showStatus('Scan cache cleared (your login is kept).', true);
    });
  });

  load();
})();
