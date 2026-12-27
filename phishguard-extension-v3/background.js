/* PhishGuard background.js v3.1 — MV3 service worker.
 * v3.1: /predict is login-gated (detector.js sends the Bearer token;
 * logged out / 401 = offline heuristic only). CLEAR_CACHE no longer
 * wipes storage.local, so it cannot delete the login token.
 *
 * v3 changes vs v2:
 *   - SITE + URL detection: after the URL score (backend ML or local
 *     heuristic), the worker injects content.js, asks it for page
 *     signals (PHISHGUARD_GET_SITE_SIGNALS, 1.5 s timeout — if the
 *     page does not answer, the URL-only verdict stands), and combines
 *     them with PhishGuard.combineUrlAndSite(). No page HTML ever
 *     leaves the browser.
 *   - SMALL ALERT POPUP: the v2 full-page warning redirect is GONE as
 *     the default flow. Instead the worker injects the 300 x 300 px
 *     alert (content.js showAlert): red + alarm for Phishing, yellow
 *     for Suspicious, green auto-dismiss for Safe. warning.html is
 *     kept in the folder for backwards compat but is no longer used
 *     automatically. The alert is shown once per URL per session for
 *     Phishing/Suspicious, and once per cached scan for Safe.
 *   - Badge, 10-minute cache, allow-list and settings are unchanged.
 */
importScripts('detector.js');

var CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes per URL
var SITE_SIGNALS_TIMEOUT_MS = 1500;
var alertedThisSession = new Set(); // normalised URLs already alerted about
var BADGE = {
  Safe: { text: 'SAFE', color: '#1f9d63' },
  Suspicious: { text: '!', color: '#f59e0b' },
  Phishing: { text: '!', color: '#d92b3a' },
  Unknown: { text: '?', color: '#0b2a5b' }
};

chrome.runtime.onInstalled.addListener(function () {
  PhishGuard.getSettings().then(function (settings) {
    chrome.storage.sync.set({
      apiUrl: settings.apiUrl,
      autoScan: settings.autoScan,
      safeThreshold: settings.safeThreshold,
      phishingThreshold: settings.phishingThreshold,
      alarmSound: settings.alarmSound,
      showSafePopup: settings.showSafePopup,
      showSuspiciousPopup: settings.showSuspiciousPopup
    });
  });
});

function isScannableUrl(rawUrl) {
  if (!rawUrl) return false;
  if (rawUrl.indexOf('http://') !== 0 && rawUrl.indexOf('https://') !== 0) return false;
  try {
    var u = new URL(rawUrl);
    var host = u.hostname.toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === '[::1]') return false;
    if (rawUrl.indexOf(chrome.runtime.getURL('')) === 0) return false;
    return true;
  } catch (e) {
    return false;
  }
}

function cacheKey(rawUrl) { return 'scan:' + rawUrl; }

function getCached(rawUrl) {
  return new Promise(function (resolve) {
    chrome.storage.local.get([cacheKey(rawUrl)], function (items) {
      var entry = items[cacheKey(rawUrl)];
      if (entry && Date.now() - entry.cachedAt < CACHE_TTL_MS) resolve(entry.result);
      else resolve(null);
    });
  });
}

function setCached(rawUrl, result) {
  var obj = {};
  obj[cacheKey(rawUrl)] = { result: result, cachedAt: Date.now() };
  chrome.storage.local.set(obj);
}

function isAllowListed(rawUrl) {
  return new Promise(function (resolve) {
    chrome.storage.local.get(['allowedUrls'], function (items) {
      var list = items.allowedUrls || [];
      resolve(list.indexOf(rawUrl) !== -1);
    });
  });
}

function setBadge(tabId, verdict) {
  var badge = BADGE[verdict] || BADGE.Unknown;
  try {
    chrome.action.setBadgeText({ text: badge.text, tabId: tabId });
    chrome.action.setBadgeBackgroundColor({ color: badge.color, tabId: tabId });
  } catch (e) { /* tab may have closed already */ }
}

function injectContentScript(tabId) {
  return chrome.scripting.executeScript({
    target: { tabId: tabId },
    files: ['content.js']
  }).then(function () { return true; }).catch(function () { return false; });
}

function requestSiteSignals(tabId) {
  return new Promise(function (resolve) {
    var done = false;
    var timer = setTimeout(function () {
      if (!done) { done = true; resolve(null); }
    }, SITE_SIGNALS_TIMEOUT_MS);
    try {
      chrome.tabs.sendMessage(tabId, { type: 'PHISHGUARD_GET_SITE_SIGNALS' }, function (response) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(response && response.signals ? response.signals : null);
      });
    } catch (e) {
      if (!done) { done = true; clearTimeout(timer); resolve(null); }
    }
  });
}

function showAlert(tabId, rawUrl, result, settings) {
  if (PhishGuard.isOwnHost(rawUrl) || result.source === 'whitelisted') return Promise.resolve(false);
  if (result.verdict === 'Safe' && !settings.showSafePopup) return Promise.resolve(false);
  if (result.verdict === 'Suspicious' && !settings.showSuspiciousPopup) return Promise.resolve(false);
  if (result.verdict !== 'Safe' && alertedThisSession.has(rawUrl)) return Promise.resolve(false);
  if (result.verdict !== 'Safe') alertedThisSession.add(rawUrl);
  return isAllowListed(rawUrl).then(function (allowed) {
    if (allowed) return false;
    return injectContentScript(tabId).then(function (injected) {
      if (!injected) return false;
      return new Promise(function (resolve) {
        chrome.tabs.sendMessage(tabId, {
          type: 'PHISHGUARD_ALERT',
          verdict: result.verdict,
          probability: result.probability,
          indicators: (result.indicators || []).slice(0, 3),
          soundOn: settings.alarmSound !== false
        }, function () { resolve(true); });
      });
    });
  }).catch(function () { return false; });
}

function scanTab(tabId, rawUrl, opts) {
  if (!isScannableUrl(rawUrl)) {
    setBadge(tabId, 'Unknown');
    return Promise.resolve(null);
  }
  var force = opts && opts.force;
  if (PhishGuard.isOwnHost(rawUrl)) {
    // Bypass any stale cached warning; own site is always Safe and
    // must never popup/beep. Still set the SAFE badge.
    return PhishGuard.analyzeUrl(rawUrl, opts).then(function (result) {
      setCached(rawUrl, result);
      setBadge(tabId, result.verdict);
      return result;
    });
  }
  return getCached(rawUrl).then(function (cached) {
    if (cached && !force) {
      setBadge(tabId, cached.verdict);
      return cached;
    }
    return PhishGuard.analyzeUrl(rawUrl, opts).then(function (urlResult) {
      // v3: add the SITE check. Inject content.js, ask for signals,
      // combine. If the page does not answer in 1.5 s, keep URL-only.
      return injectContentScript(tabId).then(function (injected) {
        if (!injected) return urlResult;
        return requestSiteSignals(tabId).then(function (signals) {
          if (!signals) return urlResult;
          return PhishGuard.getSettings().then(function (settings) {
            return PhishGuard.combineUrlAndSite(urlResult, signals, {
              safe: settings.safeThreshold,
              phishing: settings.phishingThreshold
            });
          });
        });
      }).then(function (result) {
        setCached(rawUrl, result);
        setBadge(tabId, result.verdict);
        return PhishGuard.getSettings().then(function (settings) {
          return showAlert(tabId, rawUrl, result, settings).then(function () { return result; });
        });
      });
    });
  }).catch(function (err) {
    setBadge(tabId, 'Unknown');
    return null;
  });
}

// Auto-scan when a page finishes loading.
chrome.webNavigation.onCompleted.addListener(function (details) {
  if (details.frameId !== 0) return;
  PhishGuard.getSettings().then(function (settings) {
    if (!settings.autoScan) return;
    scanTab(details.tabId, details.url);
  });
});

// Popup / warning / options / content script talk to the worker here.
chrome.runtime.onMessage.addListener(function (message, sender, sendResponse) {
  if (!message || !message.type) return false;

  if (message.type === 'SCAN_URL') {
    // Force a fresh scan (clears the cache + the alerted flag for it).
    chrome.storage.local.remove([cacheKey(message.url)], function () {
      alertedThisSession.delete(message.url);
      scanTab(message.tabId || (sender.tab && sender.tab.id), message.url, { force: true })
        .then(function (result) { sendResponse({ ok: true, result: result }); });
    });
    return true;
  }

  if (message.type === 'GET_CACHED') {
    getCached(message.url).then(function (result) {
      sendResponse({ ok: true, result: result });
    });
    return true;
  }

  if (message.type === 'ALLOW_URL') {
    chrome.storage.local.get(['allowedUrls'], function (items) {
      var list = items.allowedUrls || [];
      if (list.indexOf(message.url) === -1) list.push(message.url);
      chrome.storage.local.set({ allowedUrls: list }, function () {
        alertedThisSession.delete(message.url);
        sendResponse({ ok: true });
      });
    });
    return true;
  }

  if (message.type === 'CLEAR_CACHE') {
    // Clear scan results + allow-list ONLY. Never wipe the login
    // token (authToken/authEmail/authUser live in storage.local too).
    chrome.storage.local.get(null, function (items) {
      var keys = Object.keys(items || {}).filter(function (key) {
        return key.indexOf('scan:') === 0 || key === 'allowedUrls';
      });
      chrome.storage.local.remove(keys, function () { sendResponse({ ok: true }); });
    });
    return true;
  }

  return false;
});
