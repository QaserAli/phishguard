/* PhishGuard detector.js v3 — shared by background.js, popup.js, options.js
 * and warning.js.
 *
 * v3 adds the user's new idea on top of v2:
 *   1. SITE + URL detection. The URL score (backend ML model, or the
 *      local heuristic when the backend is offline) is combined with
 *      page-content signals collected by content.js from the loaded
 *      page itself. Content checks NEVER leave the browser: no page
 *      HTML is sent to the backend — only the URL goes to /predict.
 *   2. Login-gated ML: the backend /predict requires a Bearer token
 *      (options page login, one-click proof-of-work captcha). Logged
 *      out, or on HTTP 401, only the offline heuristic + site check run.
 *   3. A small 3x3 inch alert popup (see content.js) instead of the
 *      v2 full-screen warning page. Red + alarm for Phishing, yellow
 *      for Suspicious, green with no alarm for Safe.
 *
 * One verdict contract for the whole rebuild (website / extension / app):
 *   Safe        probability < 0.35
 *   Suspicious  0.35 <= probability < 0.75
 *   Phishing    probability >= 0.75
 *
 * Loaded as a plain script (not an ES module) so both the MV3 service
 * worker (importScripts) and popup/options/warning pages (<script>) can
 * use the same file. Exposes a single global: `PhishGuard`.
 */
(function (global) {
  'use strict';

  var DEFAULT_API_URL = 'https://phishguard-production-59e06653.up.railway.app/predict';
  var DEFAULT_SAFE_THRESHOLD = 0.35;
  var DEFAULT_PHISHING_THRESHOLD = 0.75;
  var BACKEND_TIMEOUT_MS = 3000;

  // PhishGuard's own hosts: exact hostname + HTTPS only. Never warn on
  // our own website/backend. This deliberately does NOT whitelist all
  // netlify.app / railway.app subdomains, and lookalikes such as
  // phishguard-protect.netlify.app.evil.com do not match.
  var OWN_HOSTS = [
    'phishguard-protect.netlify.app',
    'phishguard-production-59e06653.up.railway.app'
  ];

  function isOwnHost(rawUrl) {
    var parsed = typeof rawUrl === 'string' ? parseUrl(rawUrl) : rawUrl;
    return !!(parsed && parsed.protocol === 'https:' &&
      OWN_HOSTS.indexOf((parsed.hostname || '').toLowerCase()) !== -1);
  }

  function ownHostResult(rawUrl, scannedAt) {
    return {
      url: rawUrl, verdict: 'Safe', probability: 0,
      indicators: ['PhishGuard\'s own website — whitelisted, no warning.'],
      decision_source: 'own_domain_whitelist',
      model_version: 'own-host whitelist',
      source: 'whitelisted', backendAvailable: null,
      authStatus: 'whitelisted', authRequired: false,
      scannedAt: scannedAt || new Date().toISOString()
    };
  }

  // Exact-match trusted domains. Only the registrable domain itself, or
  // www./mail. etc subdomains of it, count. google.com.evil.com does NOT
  // count — its registrable domain is evil.com.
  var TRUSTED_DOMAINS = [
    'google.com', 'youtube.com', 'youtu.be', 'wikipedia.org',
    'microsoft.com', 'apple.com', 'amazon.com', 'paypal.com',
    'facebook.com', 'instagram.com', 'netflix.com', 'linkedin.com',
    'github.com', 'stackoverflow.com', 'mozilla.org', 'cloudflare.com'
  ];

  var BRANDS = [
    { name: 'google', domain: 'google.com' },
    { name: 'paypal', domain: 'paypal.com' },
    { name: 'microsoft', domain: 'microsoft.com' },
    { name: 'apple', domain: 'apple.com' },
    { name: 'amazon', domain: 'amazon.com' },
    { name: 'facebook', domain: 'facebook.com' },
    { name: 'instagram', domain: 'instagram.com' },
    { name: 'netflix', domain: 'netflix.com' },
    { name: 'youtube', domain: 'youtube.com' },
    { name: 'wikipedia', domain: 'wikipedia.org' },
    { name: 'whatsapp', domain: 'whatsapp.com' },
    { name: 'linkedin', domain: 'linkedin.com' },
    { name: 'chase', domain: 'chase.com' },
    { name: 'spotify', domain: 'spotify.com' },
    { name: 'adobe', domain: 'adobe.com' },
    { name: 'dropbox', domain: 'dropbox.com' }
  ];

  var SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'adf.ly', 'bit.do', 'mcaf.ee', 'su.pr', 'rebrand.ly',
    'cutt.ly', 'shorte.st', 'tiny.cc', 'rb.gy', 's.id'
  ];

  var SUSPICIOUS_TLDS = [
    'xyz', 'top', 'click', 'link', 'buzz', 'tk', 'ml', 'ga', 'cf',
    'gq', 'work', 'live', 'shop', 'online', 'site', 'fun', 'icu',
    'cyou', 'rest', 'zip', 'mov', 'sbs', 'quest', 'cam'
  ];

  var SUSPICIOUS_EXTENSIONS = [
    '.exe', '.scr', '.zip', '.rar', '.js', '.bat', '.cmd', '.apk',
    '.msi', '.dmg', '.iso', '.jar', '.vbs', '.ps1'
  ];

  var SUSPICIOUS_WORDS = [
    'login', 'verify', 'verification', 'secure', 'security', 'update',
    'account', 'suspended', 'confirm', 'unlock', 'signin', 'sign-in',
    'banking', 'wallet', 'password', 'support', 'helpdesk'
  ];

  function clamp(n, lo, hi) {
    return Math.max(lo, Math.min(hi, n));
  }

  function verdictForProbability(probability, thresholds) {
    var t = thresholds || {};
    var safe = typeof t.safe === 'number' ? t.safe : DEFAULT_SAFE_THRESHOLD;
    var phishing = typeof t.phishing === 'number' ? t.phishing : DEFAULT_PHISHING_THRESHOLD;
    var p = clamp(Number(probability) || 0, 0, 1);
    if (p >= phishing) return 'Phishing';
    if (p >= safe) return 'Suspicious';
    return 'Safe';
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    var la = a.length, lb = b.length;
    if (!la) return lb;
    if (!lb) return la;
    var prev = [], cur = [], i, j;
    for (j = 0; j <= lb; j++) prev[j] = j;
    for (i = 1; i <= la; i++) {
      cur[0] = i;
      for (j = 1; j <= lb; j++) {
        var cost = a[i - 1] === b[j - 1] ? 0 : 1;
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      }
      var tmp = prev; prev = cur; cur = tmp;
    }
    return prev[lb];
  }

  function parseUrl(rawUrl) {
    try { return new URL(rawUrl); } catch (e) { return null; }
  }

  function getRegistrableDomain(host) {
    var h = String(host || '').toLowerCase().replace(/^www\./, '');
    var parts = h.split('.').filter(Boolean);
    if (parts.length <= 2) return h;
    return parts.slice(-2).join('.');
  }

  function isTrustedHost(host) {
    var h = String(host || '').toLowerCase();
    var registrable = getRegistrableDomain(h);
    return TRUSTED_DOMAINS.indexOf(registrable) !== -1;
  }

  function shannonEntropy(str) {
    var counts = {}, i, ch, total = str.length, entropy = 0;
    if (!total) return 0;
    for (i = 0; i < total; i++) {
      ch = str[i];
      counts[ch] = (counts[ch] || 0) + 1;
    }
    for (ch in counts) {
      var p = counts[ch] / total;
      entropy -= p * (Math.log(p) / Math.log(2));
    }
    return entropy;
  }

  function isIpHost(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf(':') !== -1;
  }

  function findLookalike(host) {
    var registrable = getRegistrableDomain(host);
    var label = registrable.split('.')[0] || '';
    var hits = [];
    for (var i = 0; i < BRANDS.length; i++) {
      var brand = BRANDS[i];
      if (registrable === brand.domain) continue;
      if (String(host).toLowerCase().indexOf(brand.name + '.') !== -1 &&
          registrable !== brand.domain) {
        hits.push('Brand name "' + brand.name + '" appears in the address but the site is not ' + brand.domain);
        continue;
      }
      if (label.indexOf(brand.name) !== -1 && label !== brand.name) {
        hits.push('Domain looks like "' + brand.name + '" with extra words added (' + registrable + ')');
        continue;
      }
      var tokens = label.split(/[-_.]/).filter(Boolean);
      for (var t = 0; t < tokens.length; t++) {
        var token = tokens[t];
        if (token.length < 4) continue;
        var d = levenshtein(token, brand.name);
        if (d >= 1 && d <= 2 && Math.abs(token.length - brand.name.length) <= 2) {
          hits.push('Domain "' + registrable + '" is one or two letters away from "' + brand.domain + '" — possible typosquat');
          break;
        }
      }
      var squashed = label.replace(/[-_.]/g, '');
      if (squashed !== brand.name && squashed.indexOf(brand.name) === 0 &&
          squashed.length > brand.name.length + 2) {
        hits.push('Domain starts with "' + brand.name + '" but adds extra text (' + registrable + ')');
      }
    }
    return hits;
  }

  /* ------------------------------------------------------------------ */
  /* Local heuristic — URL only, no network. Returns 0..1 + reasons.    */
  /* (Unchanged from v2.)                                                */
  /* ------------------------------------------------------------------ */
  function localHeuristic(rawUrl) {
    var parsed = parseUrl(rawUrl);
    var indicators = [];
    var score = 0.05;
    var features = {};

    function add(points, reason) {
      score += points;
      indicators.push(reason);
    }

    if (!parsed) {
      return {
        probability: 0.9,
        indicators: ['This does not look like a valid web address.'],
        features: {},
        decision_source: 'local_heuristic'
      };
    }

    if (isOwnHost(parsed)) {
      return {
        probability: 0,
        indicators: ['PhishGuard\'s own website — whitelisted, no warning.'],
        features: { host: (parsed.hostname || '').toLowerCase(), https: true },
        decision_source: 'own_domain_whitelist'
      };
    }

    var host = (parsed.hostname || '').toLowerCase();
    var pathAndQuery = (parsed.pathname || '') + (parsed.search || '');
    var registrable = getRegistrableDomain(host);
    var tld = (registrable.split('.').pop() || '').toLowerCase();
    var label = registrable.split('.')[0] || '';
    var digitCount = (rawUrl.match(/\d/g) || []).length;
    var hyphenCount = (host.match(/-/g) || []).length;
    var subdomainCount = Math.max(0, host.split('.').length - 2);
    var entropy = shannonEntropy(host + pathAndQuery);

    features = {
      url_length: rawUrl.length, has_ip_address: isIpHost(host),
      dot_count: (host.match(/\./g) || []).length, https: parsed.protocol === 'https:',
      url_entropy: Math.round(entropy * 100) / 100,
      subdomain_count: subdomainCount, digit_count: digitCount,
      tld: tld, hyphen_count: hyphenCount, host: host
    };

    if (isIpHost(host)) add(0.45, 'Website uses an IP address instead of a domain name.');
    if (parsed.protocol !== 'https:') add(0.12, 'Website does not use HTTPS.');
    if (host.indexOf('xn--') !== -1) add(0.35, 'Domain uses punycode (xn--) — it may be hiding non-Latin characters that look like real letters.');
    if (rawUrl.indexOf('@') !== -1) add(0.30, 'URL contains "@" — everything before it can be fake, the real site is after it.');
    if (SHORTENERS.indexOf(registrable) !== -1 || SHORTENERS.indexOf(host) !== -1) add(0.35, 'URL shortener (' + registrable + ') hides the real destination.');
    var suspiciousExt = null;
    for (var e = 0; e < SUSPICIOUS_EXTENSIONS.length; e++) {
      if (pathAndQuery.toLowerCase().indexOf(SUSPICIOUS_EXTENSIONS[e]) !== -1) {
        suspiciousExt = SUSPICIOUS_EXTENSIONS[e]; break;
      }
    }
    if (suspiciousExt) add(0.20, 'URL points to a potentially risky file type (' + suspiciousExt + ').');
    if (SUSPICIOUS_TLDS.indexOf(tld) !== -1) add(0.12, 'Unusual top-level domain (.' + tld + ') that is often used for phishing.');
    if (parsed.port && parsed.port !== '80' && parsed.port !== '443') add(0.12, 'URL uses an unusual port (' + parsed.port + ').');
    if (rawUrl.length > 200) add(0.07, 'URL is very long (' + rawUrl.length + ' characters).');
    else if (rawUrl.length > 120) add(0.08, 'URL is long (' + rawUrl.length + ' characters).');
    else if (rawUrl.length > 75) add(0.10, 'URL is longer than most legitimate links (' + rawUrl.length + ' characters).');
    if (digitCount >= 10) add(0.05, 'URL contains many numbers (' + digitCount + ' digits).');
    else if (digitCount >= 5) add(0.08, 'URL contains several numeric characters (' + digitCount + ' digits).');
    if (hyphenCount >= 2) add(0.10, 'Domain contains multiple hyphens.');
    else if (hyphenCount === 1 && label.indexOf('-') !== -1) add(0.05, 'Domain contains a hyphen.');
    if (subdomainCount >= 4) add(0.08, 'URL contains many subdomains.');
    else if (subdomainCount >= 3) add(0.10, 'URL contains multiple subdomains.');
    if (entropy > 4.2 && rawUrl.length > 30) add(0.08, 'URL looks random / high-entropy — a sign of a generated phishing link.');
    if (pathAndQuery.indexOf('//') !== -1) add(0.10, 'URL contains a redirect ("//") inside the address.');
    if (/%[0-9a-f]{2}/i.test(rawUrl) && (rawUrl.match(/%[0-9a-f]{2}/gi) || []).length >= 3) add(0.05, 'URL contains a lot of encoded characters (%..).');

    var lookalikes = findLookalike(host);
    for (var l = 0; l < lookalikes.length; l++) add(0.50, lookalikes[l]);

    var wordsHit = [];
    for (var w = 0; w < SUSPICIOUS_WORDS.length; w++) {
      if (label.indexOf(SUSPICIOUS_WORDS[w]) !== -1) wordsHit.push(SUSPICIOUS_WORDS[w]);
    }
    if (wordsHit.length && !isTrustedHost(host)) add(0.08, 'Domain contains urgent-sounding words: ' + wordsHit.join(', ') + '.');
    if (score >= 0.30 && /login|verify|secure|account|update/i.test(pathAndQuery)) add(0.05, 'Page asks you to log in / verify an account on a suspicious-looking address.');

    var probability = clamp(score, 0.02, 0.98);
    if (!indicators.length) indicators.push('No suspicious URL characteristics were detected.');
    return {
      probability: Math.round(probability * 100) / 100,
      indicators: indicators,
      features: features,
      decision_source: 'local_heuristic'
    };
  }

  /* ------------------------------------------------------------------ */
  /* v3 — SITE detection.                                                */
  /*                                                                     */
  /* content.js inspects the loaded page in the browser and sends back  */
  /* a small signals object (no HTML, no form contents, no passwords —  */
  /* only booleans / counts / brand names). scoreSiteSignals() turns    */
  /* those signals into extra probability points + human indicators.    */
  /*                                                                     */
  /* Weights (one weak signal alone cannot flip a verdict, but two      */
  /* strong signals together can):                                      */
  /*   password input present              +0.18                        */
  /*   login form present                  +0.10                        */
  /*   form sends data to another domain   +0.25                        */
  /*   page claims a brand it is not       +0.30                        */
  /*   hidden credential inputs            +0.12                        */
  /*   many external links/forms           +0.08                        */
  /*   favicon from another domain         +0.05                        */
  /*                                                                     */
  /* Strong-phishing rule: a password form PLUS either a brand          */
  /* mismatch or a cross-domain form action is credential theft in      */
  /* progress — the combined score is raised to at least 0.80           */
  /* (Phishing), even if the URL alone looked Safe. A Safe URL with a   */
  /* password-stealing form must NOT stay Safe.                         */
  /* ------------------------------------------------------------------ */
  function scoreSiteSignals(signals) {
    var s = signals || {};
    var added = 0;
    var indicators = [];
    function add(points, reason) { added += points; indicators.push('[Site] ' + reason); }

    var hasPassword = !!s.hasPasswordInput;
    var hasLogin = !!s.hasLoginForm;
    var brandMismatch = !!s.brandMismatch;
    var actionMismatch = !!s.formActionMismatch;

    if (hasPassword) add(0.18, 'This page has a password box.');
    if (hasLogin) add(0.10, 'This page has a login form.');
    if (actionMismatch) add(0.25, 'A form on this page sends your data to a different website than the one you are on.');
    if (brandMismatch) add(0.30, 'This page claims to be "' + (s.brandMentioned || 'a well-known brand') + '" but its real address is not ' + (s.brandDomain || 'that brand') + '.');
    if (s.hiddenCredentialInputs) add(0.12, 'This page hides extra password / login fields.');
    if (s.manyExternalLinks) add(0.08, 'Most links and forms on this page point to other websites.');
    if (s.faviconMismatch) add(0.05, 'The page icon (favicon) comes from a different website.');

    var strongPhishing = (hasPassword && brandMismatch) || (hasPassword && actionMismatch);
    return {
      added: Math.round(added * 100) / 100,
      indicators: indicators,
      strongPhishing: strongPhishing,
      hasPasswordInput: hasPassword,
      brandMismatch: brandMismatch,
      formActionMismatch: actionMismatch
    };
  }

  /* Combine a URL-only result with site signals. Returns a NEW result
   * object (the input is not mutated). Trusted-domain results are
   * returned unchanged — a login form on google.com is legitimate. */
  function combineUrlAndSite(urlResult, siteSignals, thresholds) {
    if (!urlResult) return urlResult;
    if (urlResult.source === 'trusted' || urlResult.source === 'whitelisted' || urlResult.decision_source === 'trusted_domain_rule' || urlResult.decision_source === 'own_domain_whitelist') {
      return urlResult;
    }
    var site = scoreSiteSignals(siteSignals);
    if (!site.added && !site.strongPhishing) return urlResult;

    var combined = clamp((urlResult.probability || 0) + site.added, 0, 0.98);
    if (site.strongPhishing) combined = Math.max(combined, 0.80);

    var indicators = (urlResult.indicators || []).slice();
    site.indicators.forEach(function (ind) { indicators.push(ind); });

    var decision = urlResult.decision_source || 'backend_model';
    return {
      url: urlResult.url,
      verdict: verdictForProbability(combined, thresholds),
      probability: Math.round(combined * 100) / 100,
      indicators: indicators,
      decision_source: decision + '+site_check',
      model_version: urlResult.model_version,
      source: urlResult.source,
      backendAvailable: urlResult.backendAvailable,
      authStatus: urlResult.authStatus,
      authRequired: urlResult.authRequired,
      scannedAt: urlResult.scannedAt,
      siteSignals: site,
      urlProbability: urlResult.probability
    };
  }

  /* ------------------------------------------------------------------ */
  /* Backend — normalise v1 and v2 response shapes to the v2 contract.  */
  /* ------------------------------------------------------------------ */
  function normalizeBackendResponse(data, thresholds) {
    var rawProb = null;
    if (typeof data.phishing_probability === 'number') rawProb = data.phishing_probability;
    else if (typeof data.probability === 'number') rawProb = data.probability;
    else if (typeof data.model_phishing_probability === 'number') rawProb = data.model_phishing_probability;
    if (rawProb !== null && rawProb > 1) rawProb = rawProb / 100;
    if (rawProb === null) {
      var pred = String(data.prediction || data.verdict || '').toLowerCase();
      rawProb = pred.indexOf('phish') !== -1 ? 0.9 : 0.1;
    }
    var probability = clamp(rawProb, 0, 1);
    var verdict = verdictForProbability(probability, thresholds);
    var indicators = Array.isArray(data.indicators) && data.indicators.length
      ? data.indicators.map(String)
      : ['No indicators were returned by the backend.'];
    return {
      probability: Math.round(probability * 100) / 100,
      verdict: verdict,
      indicators: indicators,
      decision_source: data.decision_source || 'backend_model',
      model_version: data.model_version || data.model_name || 'backend v1 (unversioned)'
    };
  }

  function fetchWithTimeout(url, options, timeoutMs) {
    var controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, timeoutMs || BACKEND_TIMEOUT_MS);
    var opts = Object.assign({}, options || {}, { signal: controller.signal });
    return fetch(url, opts).then(function (res) {
      clearTimeout(timer);
      return res;
    }).catch(function (err) {
      clearTimeout(timer);
      throw err;
    });
  }

  /* ------------------------------------------------------------------ */
  /* Auth — token in chrome.storage.local (never sync: a login token   */
  /* must not roam to other machines). Login/logout/captcha live here  */
  /* so options, popup and the service worker share one contract.      */
  /* ------------------------------------------------------------------ */
  var AUTH_KEYS = ['authToken', 'authEmail', 'authUser'];

  // apiUrl points at .../predict; auth/captcha sit beside it.
  function apiBaseFromUrl(apiUrl) {
    return (apiUrl || DEFAULT_API_URL).replace(/\/$/, '').replace(/\/predict$/, '');
  }

  function storageLocal() {
    return (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local)
      ? chrome.storage.local : null;
  }

  function getAuth() {
    var store = storageLocal();
    if (!store) return Promise.resolve({ token: null, email: null, user: null });
    return new Promise(function (resolve) {
      store.get(AUTH_KEYS, function (items) {
        items = items || {};
        resolve({
          token: items.authToken || null,
          email: items.authEmail || null,
          user: items.authUser || null
        });
      });
    });
  }

  function setAuth(token, email, user) {
    var store = storageLocal();
    if (!store) return Promise.resolve();
    return new Promise(function (resolve) {
      store.set({ authToken: token, authEmail: email || null, authUser: user || null },
        function () { resolve(); });
    });
  }

  function clearAuth() {
    var store = storageLocal();
    if (!store) return Promise.resolve();
    return new Promise(function (resolve) {
      store.remove(AUTH_KEYS, function () { resolve(); });
    });
  }

  function backendError(data, status) {
    var detail = data && data.detail;
    if (Array.isArray(detail)) {
      detail = detail.map(function (d) { return (d && d.msg) || String(d); }).join('; ');
    }
    var err = new Error(detail || (data && data.message) || ('Backend returned HTTP ' + status));
    err.status = status;
    return err;
  }

  function readJson(response) {
    return response.json().catch(function () { return {}; }).then(function (data) {
      if (!response.ok) throw backendError(data, response.status);
      return data;
    });
  }

  /* One-click "I'm not a robot": GET /captcha, then solve the
   * proof-of-work exactly as the website does (captcha.py contract):
   *   prefix = hex SHA-256(challenge)
   *   find nonce so SHA-256(prefix + ":" + nonce) has `difficulty`
   *   leading zero BITS.
   * Web Crypto, no typing. Batched so a hard challenge does not take
   * one awaited digest at a time. */
  function hasLeadingZeroBits(bytes, bits) {
    var fullBytes = Math.floor(bits / 8);
    for (var i = 0; i < fullBytes; i++) if (bytes[i] !== 0) return false;
    var rem = bits % 8;
    if (rem && (bytes[fullBytes] >> (8 - rem)) !== 0) return false;
    return true;
  }

  function solveProofOfWork(challenge, difficulty) {
    var encoder = new TextEncoder();
    var BATCH = 128;
    var MAX_NONCE = 20000000;
    return crypto.subtle.digest('SHA-256', encoder.encode(String(challenge)))
      .then(function (prefixBuf) {
        var prefix = Array.prototype.map.call(new Uint8Array(prefixBuf), function (b) {
          return ('0' + b.toString(16)).slice(-2);
        }).join('');
        function tryBatch(start) {
          if (start > MAX_NONCE) return Promise.reject(new Error('Captcha proof-of-work timed out — please tick the box again.'));
          var jobs = [];
          for (var n = start; n < start + BATCH; n++) {
            (function (nonce) {
              jobs.push(crypto.subtle.digest('SHA-256', encoder.encode(prefix + ':' + nonce))
                .then(function (buf) {
                  return hasLeadingZeroBits(new Uint8Array(buf), difficulty) ? nonce : null;
                }));
            })(n);
          }
          return Promise.all(jobs).then(function (results) {
            for (var i = 0; i < results.length; i++) {
              if (results[i] !== null) return String(results[i]);
            }
            return tryBatch(start + BATCH);
          });
        }
        return tryBatch(0);
      });
  }

  function fetchCaptcha(apiUrl) {
    return fetchWithTimeout(apiBaseFromUrl(apiUrl) + '/captcha', { method: 'GET' }, 10000)
      .then(readJson);
  }

  function login(apiUrl, email, password, captchaId, captchaAnswer) {
    return fetchWithTimeout(apiBaseFromUrl(apiUrl) + '/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: email, password: password,
        captcha_id: captchaId, captcha_answer: captchaAnswer
      })
    }, 15000).then(readJson).then(function (data) {
      if (!data || !data.token) throw new Error('Login failed — the server did not return a token.');
      var user = data.user || null;
      var userEmail = (user && user.email) || email;
      return setAuth(data.token, userEmail, user).then(function () {
        return { token: data.token, email: userEmail, user: user };
      });
    });
  }

  function logout(apiUrl) {
    return getAuth().then(function (auth) {
      var done = function () { return clearAuth(); };
      if (!auth.token) return done();
      return fetchWithTimeout(apiBaseFromUrl(apiUrl) + '/auth/logout', {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + auth.token }
      }, 10000).then(done, done); // clear locally even if the call fails
    });
  }

  function tryBackend(rawUrl, apiUrl, timeoutMs) {
    var endpoint = (apiUrl || DEFAULT_API_URL).replace(/\/$/, '');
    return getAuth().then(function (auth) {
      if (!auth.token) {
        var err = new Error('Not logged in — log in for the ML check.');
        err.code = 'NOT_LOGGED_IN';
        err.status = 401;
        throw err;
      }
      return fetchWithTimeout(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer ' + auth.token
        },
        body: JSON.stringify({ url: rawUrl, use_token: false, source: 'extension' })
      }, timeoutMs || BACKEND_TIMEOUT_MS).then(function (response) {
        return readJson(response).catch(function (err) {
          if (err && err.status === 401) {
            // Token revoked/expired: drop it so the UI prompts re-login.
            return clearAuth().then(function () { throw err; });
          }
          throw err;
        });
      });
    });
  }

  function getSettings() {
    var defaults = {
      apiUrl: DEFAULT_API_URL,
      autoScan: true,
      safeThreshold: DEFAULT_SAFE_THRESHOLD,
      phishingThreshold: DEFAULT_PHISHING_THRESHOLD,
      alarmSound: true,
      showSafePopup: true,
      showSuspiciousPopup: true
    };
    if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.sync) {
      return Promise.resolve(defaults);
    }
    return new Promise(function (resolve) {
      chrome.storage.sync.get(defaults, function (items) {
        var storedApiUrl = items.apiUrl || defaults.apiUrl;
        if (/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//.test(storedApiUrl)) {
          storedApiUrl = defaults.apiUrl; // old local default; hosted API now
        }
        resolve({
          apiUrl: storedApiUrl,
          autoScan: items.autoScan !== false,
          safeThreshold: typeof items.safeThreshold === 'number' ? items.safeThreshold : defaults.safeThreshold,
          phishingThreshold: typeof items.phishingThreshold === 'number' ? items.phishingThreshold : defaults.phishingThreshold,
          alarmSound: items.alarmSound !== false,
          showSafePopup: items.showSafePopup !== false,
          showSuspiciousPopup: items.showSuspiciousPopup !== false
        });
      });
    });
  }

  /* Main entry point: trusted -> backend -> local fallback. (URL only —
   * the background worker adds site signals afterwards via
   * combineUrlAndSite, so popup/manual scans and auto-scans share it.) */
  function analyzeUrl(rawUrl, options) {
    var opts = options || {};
    return getSettings().then(function (settings) {
      var thresholds = {
        safe: opts.safeThreshold != null ? opts.safeThreshold : settings.safeThreshold,
        phishing: opts.phishingThreshold != null ? opts.phishingThreshold : settings.phishingThreshold
      };
      var apiUrl = opts.apiUrl || settings.apiUrl;
      var parsed = parseUrl(rawUrl);
      var host = parsed ? (parsed.hostname || '').toLowerCase() : '';
      var scannedAt = new Date().toISOString();

      if (parsed && isOwnHost(parsed)) {
        return ownHostResult(rawUrl, scannedAt);
      }

      if (parsed && isTrustedHost(host)) {
        return {
          url: rawUrl, verdict: 'Safe', probability: 0.02,
          indicators: ['Trusted domain — exact match for a well-known site.'],
          decision_source: 'trusted_domain_rule',
          model_version: 'allowlist v2',
          source: 'trusted', backendAvailable: null, authStatus: 'trusted',
          authRequired: false, scannedAt: scannedAt
        };
      }

      return tryBackend(rawUrl, apiUrl).then(function (data) {
        var norm = normalizeBackendResponse(data, thresholds);
        return {
          url: rawUrl, verdict: norm.verdict, probability: norm.probability,
          indicators: norm.indicators, decision_source: norm.decision_source,
          model_version: norm.model_version, source: 'backend',
          backendAvailable: true, authStatus: 'logged_in', authRequired: false,
          scannedAt: scannedAt
        };
      }).catch(function (err) {
        // Logged out / session expired / backend down: offline
        // heuristic only, and say which one it was.
        var loggedOut = !!(err && err.code === 'NOT_LOGGED_IN');
        var expired = !!(err && err.status === 401 && !loggedOut);
        var local = localHeuristic(rawUrl);
        return {
          url: rawUrl, verdict: verdictForProbability(local.probability, thresholds),
          probability: local.probability, indicators: local.indicators,
          decision_source: 'local_heuristic',
          model_version: 'local heuristic v2 (offline fallback)',
          source: 'local', backendAvailable: false,
          authStatus: loggedOut ? 'logged_out' : (expired ? 'session_expired' : 'offline'),
          authRequired: loggedOut || expired,
          scannedAt: scannedAt
        };
      });
    });
  }

  function testBackend(apiUrl) {
    return tryBackend('https://www.google.com/', apiUrl, BACKEND_TIMEOUT_MS)
      .then(function () { return { ok: true }; })
      .catch(function (err) { return { ok: false, error: String(err && err.message || err) }; });
  }

  global.PhishGuard = {
    DEFAULT_API_URL: DEFAULT_API_URL,
    DEFAULT_SAFE_THRESHOLD: DEFAULT_SAFE_THRESHOLD,
    DEFAULT_PHISHING_THRESHOLD: DEFAULT_PHISHING_THRESHOLD,
    TRUSTED_DOMAINS: TRUSTED_DOMAINS,
    OWN_HOSTS: OWN_HOSTS,
    isOwnHost: isOwnHost,
    BRANDS: BRANDS,
    verdictForProbability: verdictForProbability,
    localHeuristic: localHeuristic,
    normalizeBackendResponse: normalizeBackendResponse,
    tryBackend: tryBackend,
    testBackend: testBackend,
    apiBaseFromUrl: apiBaseFromUrl,
    getAuth: getAuth,
    clearAuth: clearAuth,
    fetchCaptcha: fetchCaptcha,
    solveProofOfWork: solveProofOfWork,
    login: login,
    logout: logout,
    getSettings: getSettings,
    analyzeUrl: analyzeUrl,
    isTrustedHost: isTrustedHost,
    getRegistrableDomain: getRegistrableDomain,
    levenshtein: levenshtein,
    scoreSiteSignals: scoreSiteSignals,
    combineUrlAndSite: combineUrlAndSite
  };
})(typeof self !== 'undefined' ? self : this);
