/* PhishGuard website — app.js
 * Backend contract:
 *  POST /auth/signup {email,password,captcha_id,captcha_answer} -> {token,recovery_code,user}
 *    Always Free; user.token_balance starts at 5.
 *  POST /auth/login {email,password,captcha_id,captcha_answer} -> {token,user}
 *  GET /auth/me (Bearer) -> {user} (user includes token_balance)
 *  POST /auth/plan (Bearer) {plan} -> {user}; upgrades cost tokens
 *    (Pro 20, Premium 50, Pro->Premium 30), downgrades free, 400 if insufficient.
 *  POST /predict (Bearer) {url,use_token,source:'website'} -> verdict+usage+token_balance;
 *    use_token deducts 1 server-side, 400 at 0 tokens.
 *  POST /tokens/claim (Bearer) -> {token_balance,claimed,next_claim_at};
 *    10 complimentary tokens once/7 days, 429 cooldown.
 *  POST /auth/recovery-code (Bearer) -> {recovery_code}
 *  POST /auth/reset-password {email,recovery_code,new_password,captcha_id,captcha_answer}
 *    -> {message,recovery_code:new}; revokes sessions.
 *  POST /auth/logout (Bearer) revokes session.
 *  GET /health -> only {status,model_loaded,model_version}.
 * Token balance is server-stored and only read from API responses.
 * Browser stores only session token + scan history (local, max 20).
 * Plans/month Free 5 Pro 100 Premium 1000, Early Bird double.
 * Tiers Safe <0.35, Suspicious 0.35-<0.75, Phishing >=0.75.
 */
var API_BASE_URL='https://phishguard-production-59e06653.up.railway.app';
var TOKEN_KEY='phishguard_token', HISTORY_KEY='phishguard_history';
var SAFE_THRESHOLD=0.35, PHISHING_THRESHOLD=0.75;
var PLANS={free:5,pro:100,premium:1000};
var PLAN_TOKEN_COSTS={free:0,pro:20,premium:50};
var PLAN_ORDER={free:0,pro:1,premium:2};
var _memoryStore={};
function storeGet(k){try{if(typeof localStorage!=='undefined')return localStorage.getItem(k);}catch(e){}return Object.prototype.hasOwnProperty.call(_memoryStore,k)?_memoryStore[k]:null;}
function storeSet(k,v){try{if(typeof localStorage!=='undefined'){localStorage.setItem(k,v);return;}}catch(e){}_memoryStore[k]=v;}
function storeRemove(k){try{if(typeof localStorage!=='undefined'){localStorage.removeItem(k);return;}}catch(e){}delete _memoryStore[k];}
function storeJson(k,f){try{var r=storeGet(k);return r?JSON.parse(r):f;}catch(e){return f;}}
function normalizeUrl(input){var t=(input||'').trim();if(!t)return null;if(!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(t))t='https://'+t;try{return new URL(t).toString();}catch(e){return null;}}
function verdictFor(p){if(p>=PHISHING_THRESHOLD)return'Phishing';if(p>=SAFE_THRESHOLD)return'Suspicious';return'Safe';}
function probabilityOf(d){if(d&&typeof d.phishing_probability==='number')return d.phishing_probability;if(d&&typeof d.probability==='number')return d.probability;return null;}
function verdictInfo(d){var p=probabilityOf(d);var v=(d&&d.verdict)||(p===null?'Unknown':verdictFor(p));var css=v==='Phishing'?'phishing':v==='Suspicious'?'suspicious':v==='Safe'?'safe':'';return{verdict:v,probability:p,css:css,percent:p===null?'—':Math.round(p*100)+'%',indicators:(d&&d.indicators&&d.indicators.length)?d.indicators:['No specific reasons returned.'],decisionSource:(d&&d.decision_source)||'—',modelVersion:(d&&d.model_version)||'—',paidWithToken:!!(d&&d.paid_with_token),tokenBalance:d&&typeof d.token_balance==='number'?d.token_balance:null,usage:d&&d.usage?d.usage:null};}
function monthlyLimit(plan,early){return (PLANS[plan]||PLANS.free)*(early?2:1);}
function planUpgradeCost(cur,target){if(!(target in PLAN_TOKEN_COSTS))return 0;if(!(cur in PLAN_TOKEN_COSTS))return PLAN_TOKEN_COSTS[target];if(PLAN_ORDER[target]<=PLAN_ORDER[cur])return 0;return PLAN_TOKEN_COSTS[target]-PLAN_TOKEN_COSTS[cur];}
function planName(p){return p?p.charAt(0).toUpperCase()+p.slice(1):'Free';}
function getHistory(){return storeJson(HISTORY_KEY,[]);}
function addHistory(url,info){var l=getHistory();l.unshift({url:url,verdict:info.verdict,percent:info.percent,at:new Date().toISOString()});storeSet(HISTORY_KEY,JSON.stringify(l.slice(0,20)));return l;}
function authHeaders(token){var h={'Content-Type':'application/json'};if(token)h['Authorization']='Bearer '+token;return h;}
async function apiError(response){var data=null;try{data=await response.json();}catch(e){}var detail=data&&data.detail;var msg=typeof detail==='string'?detail:detail&&typeof detail.message==='string'?detail.message:data&&typeof data.message==='string'?data.message:'Backend returned HTTP '+response.status;var err=new Error(msg);err.status=response.status;err.data=data;err.nextClaimAt=(data&&data.next_claim_at)||(detail&&typeof detail==='object'&&detail.next_claim_at)||null;err.tokenBalance=data&&typeof data.token_balance==='number'?data.token_balance:null;return err;}
async function fetchCaptcha(){var r=await fetch(API_BASE_URL+'/captcha');if(!r.ok)throw await apiError(r);return r.json();}
async function solveCaptchaPow(challenge,difficulty){
  var enc=new TextEncoder();
  var prefixBuf=await crypto.subtle.digest('SHA-256',enc.encode(challenge));
  var prefix=Array.from(new Uint8Array(prefixBuf)).map(function(b){return b.toString(16).padStart(2,'0');}).join('');
  function valid(bytes){var bits=0;for(var i=0;i<bytes.length;i++){if(bytes[i]===0){bits+=8;continue;}bits+=Math.clz32(bytes[i])-24;break;}return bits>=difficulty;}
  var nonce=0,BATCH=64;
  while(true){var jobs=[];for(var i=0;i<BATCH;i++){(function(n){jobs.push(crypto.subtle.digest('SHA-256',enc.encode(prefix+':'+n)).then(function(buf){return{n:n,bytes:new Uint8Array(buf)};}));})(nonce+i);}
    var results=await Promise.all(jobs);
    for(var j=0;j<results.length;j++){if(valid(results[j].bytes))return String(results[j].n);}
    nonce+=BATCH;}
}
async function signup(email,password,captcha){var r=await fetch(API_BASE_URL+'/auth/signup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:email,password:password,captcha_id:captcha?captcha.id:'',captcha_answer:captcha?captcha.answer:''})});if(!r.ok){var e=await apiError(r);e.kind=r.status===409?'exists':r.status===422?'invalid':'http';throw e;}return r.json();}
async function login(email,password,captcha){var r=await fetch(API_BASE_URL+'/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:email,password:password,captcha_id:captcha?captcha.id:'',captcha_answer:captcha?captcha.answer:''})});if(!r.ok){var e=await apiError(r);e.kind=r.status===401?'wrong-password':'http';throw e;}return r.json();}
async function logoutRequest(token){var r=await fetch(API_BASE_URL+'/auth/logout',{method:'POST',headers:authHeaders(token)});if(!r.ok)throw await apiError(r);try{return await r.json();}catch(e){return{};}}
async function fetchMe(token){var r=await fetch(API_BASE_URL+'/auth/me',{headers:authHeaders(token)});if(!r.ok){var e=await apiError(r);e.kind='unauthorized';throw e;}return r.json();}
async function changePlan(token,plan){var r=await fetch(API_BASE_URL+'/auth/plan',{method:'POST',headers:authHeaders(token),body:JSON.stringify({plan:plan})});if(!r.ok){var e=await apiError(r);e.kind=r.status===401?'unauthorized':r.status===400?'insufficient-tokens':'http';throw e;}return r.json();}
async function claimTokens(token){var r=await fetch(API_BASE_URL+'/tokens/claim',{method:'POST',headers:authHeaders(token)});if(!r.ok){var e=await apiError(r);e.kind=r.status===401?'unauthorized':r.status===429?'cooldown':'http';throw e;}return r.json();}
async function generateRecoveryCode(token){var r=await fetch(API_BASE_URL+'/auth/recovery-code',{method:'POST',headers:authHeaders(token)});if(!r.ok){var e=await apiError(r);e.kind=r.status===401?'unauthorized':'http';throw e;}return r.json();}
async function resetPassword(email,recoveryCode,newPassword,captcha){var r=await fetch(API_BASE_URL+'/auth/reset-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:email,recovery_code:recoveryCode,new_password:newPassword,captcha_id:captcha?captcha.id:'',captcha_answer:captcha?captcha.answer:''})});if(!r.ok){var e=await apiError(r);e.kind=r.status===422?'invalid':'http';throw e;}return r.json();}
async function predictUrl(url,token,useToken){
  if(!token){var n=new Error('Log in first to check URLs.');n.kind='no-token';throw n;}
  var r;try{r=await fetch(API_BASE_URL+'/predict',{method:'POST',headers:authHeaders(token),body:JSON.stringify({url:url,use_token:!!useToken,source:'website'})});}
  catch(e){var o=new Error('Backend is offline — could not reach '+API_BASE_URL);o.kind='offline';throw o;}
  if(!r.ok){var err=await apiError(r);err.kind=r.status===401?'unauthorized':r.status===429?'limit':r.status===400&&/token/i.test(err.message)?'insufficient-tokens':(r.status===400||r.status===422)?'invalid':r.status===503?'model':'http';throw err;}
  return r.json();
}
async function fetchDomainInfo(url,token){var r=await fetch(API_BASE_URL+'/domain-info',{method:'POST',headers:authHeaders(token),body:JSON.stringify({url:url})});if(!r.ok)throw new Error('Domain info HTTP '+r.status);return r.json();}
async function fetchAdminOverview(token){var r=await fetch(API_BASE_URL+'/admin/overview',{headers:authHeaders(token)});if(!r.ok)throw await apiError(r);return r.json();}
async function checkBackendHealth(){
  try{var r=await fetch(API_BASE_URL+'/health');if(!r.ok)return{online:false};var d=await r.json();
    return{online:d.status==='healthy'||d.status==='ok',status:d.status||null,modelLoaded:!!d.model_loaded,modelVersion:d.model_version||null};}
  catch(e){return{online:false};}
}
if(typeof document!=='undefined'){
document.addEventListener('DOMContentLoaded',function(){
  function $(id){return document.getElementById(id);}
  function getToken(){return storeGet(TOKEN_KEY);}
  function setToken(t){storeSet(TOKEN_KEY,t);}
  function clearToken(){storeRemove(TOKEN_KEY);}
  function escapeHtml(t){return String(t).replace(/[&<>\"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',"'":'&#39;'}[c];});}
  function formatDateTime(v){if(!v)return null;var d=new Date(v);return isNaN(d.getTime())?String(v):d.toLocaleString();}
  var currentUser=null, serverTokenBalance=null, mode='login';
  var navToggle=$('nav-toggle'),mainNav=$('main-nav');
  if(navToggle&&mainNav)navToggle.addEventListener('click',function(){var open=mainNav.classList.toggle('open');navToggle.setAttribute('aria-expanded',open?'true':'false');});
  var page=(location.pathname.split('/').pop()||'index.html').replace('.html','')||'index';
  document.querySelectorAll('[data-nav]').forEach(function(a){if(a.getAttribute('data-nav')===page)a.classList.add('active');});
  function setStatus(h){var dot=$('backend-dot'),text=$('backend-status-text');if(!dot||!text)return;
    if(h.online){dot.className='dot dot-green';text.textContent=h.modelLoaded?'Backend online · '+(h.modelVersion||'model loaded'):'Backend online · model NOT loaded';}
    else{dot.className='dot dot-red';text.textContent='Backend offline — try again shortly';}}
  function updatePlanButtons(){
    document.querySelectorAll('.plan-btn[data-plan]').forEach(function(button){
      var plan=button.getAttribute('data-plan');
      if(!currentUser){button.disabled=false;button.textContent=plan==='free'?'Start free — everyone starts on Free':'Sign up, then upgrade — '+PLAN_TOKEN_COSTS[plan]+' tokens';return;}
      if(plan===currentUser.plan){button.disabled=true;button.textContent='Current plan — '+planName(plan);return;}
      var cost=planUpgradeCost(currentUser.plan,plan);button.disabled=false;
      button.textContent=cost>0?'Upgrade to '+planName(plan)+' — '+cost+' tokens':'Downgrade to '+planName(plan)+' — free';
    });
  }
  function renderTokens(){
    var display=serverTokenBalance===null?'—':String(serverTokenBalance);
    ['token-balance','token-balance-account','token-balance-nav','token-balance-pricing'].forEach(function(id){var el=$(id);if(el)el.textContent=display;});
    var prompt=$('tokens-login-prompt');if(prompt)prompt.hidden=!!currentUser;
    var claim=$('claim-tokens');if(claim&&!claim.dataset.cooldownUntil)claim.disabled=!currentUser;
    var useToken=$('use-token');
    if(useToken){var label=$('use-token-label');
      if(!currentUser||serverTokenBalance===null){useToken.checked=false;useToken.disabled=true;if(label)label.textContent='Pay with 1 token instead of a monthly check (log in to see your server token balance)';}
      else if(serverTokenBalance<1){useToken.checked=false;useToken.disabled=true;if(label)label.textContent='Pay with 1 token instead of a monthly check (you have 0 tokens — claim 10 complimentary tokens on the Tokens page)';}
      else{useToken.disabled=false;if(label)label.textContent='Pay with 1 token instead of a monthly check (you have '+serverTokenBalance+' token'+(serverTokenBalance===1?'':'s')+')';}}
    updatePlanButtons();
    if(currentUser)updateUsage(currentUser);
  }
  function applyServerTokenBalance(v){if(typeof v==='number'&&!isNaN(v)){serverTokenBalance=v;if(currentUser)currentUser.token_balance=v;}renderTokens();}
  function renderHistory(){
    var list=getHistory(),ul=$('history-list');
    if(ul)ul.innerHTML=list.length?list.slice(0,10).map(function(e){var css=e.verdict==='Phishing'?'phishing':e.verdict==='Suspicious'?'suspicious':'safe';return'<li><span class="badge badge-'+css+'">'+escapeHtml(e.verdict)+'</span> '+escapeHtml(e.percent)+' — '+escapeHtml(e.url)+'</li>';}).join(''):'<li class="muted">No checks yet.</li>';
    var tbody=$('history-table-body');
    if(tbody)tbody.innerHTML=list.length?list.map(function(e){var css=e.verdict==='Phishing'?'phishing':e.verdict==='Suspicious'?'suspicious':'safe';return'<tr><td><span class="badge badge-'+css+'">'+escapeHtml(e.verdict)+'</span></td><td>'+escapeHtml(e.url)+'</td><td>'+escapeHtml(e.percent)+'</td><td>'+escapeHtml(new Date(e.at).toLocaleString())+'</td></tr>';}).join(''):'<tr><td colspan="4" class="muted">No checks yet — scan a URL on the Scan page.</td></tr>';
    var total=$('stat-scans');if(total)total.textContent=String(list.length);
  }
  function setLoggedInUI(user){
    var loggedIn=!!user;
    ['nav-login','nav-signup'].forEach(function(id){var el=$(id);if(el)el.hidden=loggedIn;});
    ['nav-account','nav-logout','nav-tokens','nav-admin'].forEach(function(id){var el=$(id);if(el)el.hidden=!loggedIn;});
    var chip=$('account-chip');if(chip)chip.hidden=!loggedIn;
    if(user){
      ['account-email','usage-email'].forEach(function(id){var el=$(id);if(el)el.textContent=user.email;});
      ['account-plan-badge','usage-plan-badge'].forEach(function(id){var el=$(id);if(el)el.textContent=planName(user.plan);});
      ['account-early-badge','usage-early-badge'].forEach(function(id){var el=$(id);if(el)el.hidden=!user.is_early_bird;});
      document.querySelectorAll('.plan-card').forEach(function(card){var cur=card.getAttribute('data-plan-card')===user.plan;var tag=card.querySelector('.current-plan-tag');if(tag)tag.hidden=!cur;});
      if(typeof user.token_balance==='number')serverTokenBalance=user.token_balance;
      updateUsage(user);
    }else{
      serverTokenBalance=null;
      document.querySelectorAll('.plan-card .current-plan-tag').forEach(function(tag){tag.hidden=true;});
    }
    renderTokens();
  }
  function canCheckWithToken(){var el=$('use-token');return!!(el&&el.checked)&&serverTokenBalance!==null&&serverTokenBalance>=1;}
  function updateUsage(user){
    var limit=user.monthly_limit,used=user.used_this_month;
    var t=$('usage-text');if(t)t.textContent=used+' / '+limit+' used this month';
    var r=$('usage-reset');if(r)r.textContent='Resets '+user.resets_on;
    var rem=$('usage-remaining');if(rem)rem.textContent=user.remaining_this_month>0?user.remaining_this_month+' check'+(user.remaining_this_month===1?'':'s')+' left this month.':'Monthly limit reached — tick "Pay with 1 token" on the Scan page to keep checking, claim tokens, upgrade your plan, or wait for next month.';
    var fill=$('usage-fill');if(fill){fill.style.width=limit>0?Math.round((used/limit)*100)+'%':'0%';fill.className='usage-fill'+(used>=limit?' full':used/limit>=0.8?' near':'');}
    var btn=$('check-button');if(btn)btn.disabled=used>=limit&&!canCheckWithToken();
    var s=$('stat-usage');if(s)s.textContent=used+' / '+limit;
    var p=$('stat-plan');if(p)p.textContent=planName(user.plan)+(user.is_early_bird?' (Early Bird ×2)':'');
  }
  function userFrom(data){var u=(data&&data.user)||null;if(u&&data&&typeof data.token_balance==='number'&&typeof u.token_balance!=='number')u.token_balance=data.token_balance;return u;}
  function renderUser(user){currentUser=user;setLoggedInUI(user);
    var a=$('auth-card');if(a)a.hidden=true;
    var ac=$('account-card');if(ac&&page==='account')ac.hidden=false;
    var lr=$('login-required');if(lr)lr.hidden=true;}
  function logOut(message){clearToken();currentUser=null;serverTokenBalance=null;setLoggedInUI(null);
    var a=$('auth-card');if(a)a.hidden=false;
    var ac=$('account-card');if(ac&&page==='account')ac.hidden=true;
    var lr=$('login-required');if(lr)lr.hidden=false;
    var btn=$('check-button');if(btn)btn.disabled=true;
    var rb=$('result');if(rb)rb.hidden=true;
    if(message){var err=$('auth-error');if(err){err.textContent=message;err.hidden=false;}}}
  async function refreshMe(){var token=getToken();if(!token){currentUser=null;setLoggedInUI(null);return false;}
    try{var data=await fetchMe(token);renderUser(userFrom(data));return true;}
    catch(e){logOut('Your session ended — please log in again.');return false;}}
  document.querySelectorAll('.copy-recovery-btn').forEach(function(button){
    button.addEventListener('click',async function(){
      var target=$(button.getAttribute('data-copy-target'));if(!target)return;
      var code=target.textContent.trim();
      try{await navigator.clipboard.writeText(code);button.textContent='Copied ✓';}
      catch(e){var area=document.createElement('textarea');area.value=code;document.body.appendChild(area);area.select();
        try{document.execCommand('copy');button.textContent='Copied ✓';}catch(e2){button.textContent='Select the code and copy it manually';}
        document.body.removeChild(area);}
      setTimeout(function(){button.textContent='Copy recovery code';},3000);
    });
  });
  function showBoxError(id,message){var err=$(id);if(err){err.textContent=message;err.hidden=false;}}
  function makeCaptcha(ids,onError){
    var state={id:'',answer:'',busy:false,done:false};
    var check=$(ids.check),square=$(ids.square),box=$(ids.box),label=$(ids.label);
    function reset(){state={id:'',answer:'',busy:false,done:false};
      if(box)box.classList.remove('captcha-done','captcha-busy');
      if(square)square.textContent='';
      if(label)label.textContent="I'm not a robot";
      if(check){check.disabled=false;check.setAttribute('aria-pressed','false');}}
    async function run(){
      if(state.busy||state.done)return;
      state.busy=true;
      if(box)box.classList.add('captcha-busy');
      if(square)square.textContent='';
      if(label)label.textContent='Verifying…';
      if(check)check.disabled=true;
      var started=Date.now();
      try{
        var data=await fetchCaptcha();
        var nonce=await solveCaptchaPow(data.challenge,data.difficulty||14);
        var wait=900-(Date.now()-started);
        if(wait>0)await new Promise(function(r){setTimeout(r,wait);});
        state.id=data.captcha_id;state.answer=nonce;state.done=true;
        if(box){box.classList.remove('captcha-busy');box.classList.add('captcha-done');}
        if(square)square.textContent='✓';
        if(label)label.textContent='Verified';
        if(check)check.setAttribute('aria-pressed','true');
      }catch(e){reset();if(onError)onError('Verification failed — please tick the box again.');}
      finally{state.busy=false;if(check&&!state.done)check.disabled=false;}
    }
    if(check)check.addEventListener('click',run);
    return{reset:reset,run:run,value:function(){return{id:state.id,answer:state.answer};},ready:function(){return!!(state.id&&state.answer);}};
  }
  var authForm=$('auth-form'),authCaptcha=null;
  if(authForm){
    mode=authForm.getAttribute('data-mode')||'login';
    authCaptcha=makeCaptcha({check:'captcha-check',square:'captcha-square',box:'captcha-box',label:'captcha-label'},function(m){showBoxError('auth-error',m);});
    authForm.addEventListener('submit',async function(event){
      event.preventDefault();
      var email=$('auth-email').value.trim(),password=$('auth-password').value;
      var authError=$('auth-error'),authSubmit=$('auth-submit');
      if(authError)authError.hidden=true;
      if(!email||!password){showBoxError('auth-error','Enter your email and password.');return;}
      if(mode==='signup'&&password.length<8){showBoxError('auth-error','Password must be at least 8 characters.');return;}
      if(!authCaptcha.ready()){showBoxError('auth-error','Please tick the "I\'m not a robot" box to verify.');authCaptcha.run();return;}
      if(authSubmit)authSubmit.disabled=true;
      try{
        var data=mode==='signup'?await signup(email,password,authCaptcha.value()):await login(email,password,authCaptcha.value());
        setToken(data.token);renderUser(userFrom(data));
        if(mode==='signup'&&data.recovery_code){
          authForm.hidden=true;
          var panel=$('recovery-panel'),codeEl=$('signup-recovery-code');
          if(codeEl)codeEl.textContent=data.recovery_code;
          if(panel){panel.hidden=false;panel.scrollIntoView({block:'center'});}
        }else{location.href='account.html';}
      }catch(e){
        authCaptcha.reset();
        showBoxError('auth-error',e.kind==='exists'?'That email is already registered. Log in instead.':e.kind==='wrong-password'?'Wrong email or password.':(e.message||'Could not reach the backend. Is it running?'));
      }finally{if(authSubmit)authSubmit.disabled=false;}
    });
  }
  var recoveryContinue=$('recovery-continue');
  if(recoveryContinue)recoveryContinue.addEventListener('click',function(){location.href='account.html';});
  var resetForm=$('reset-form');
  if(resetForm){
    var resetCaptcha=makeCaptcha({check:'reset-captcha-check',square:'reset-captcha-square',box:'reset-captcha-box',label:'reset-captcha-label'},function(m){showBoxError('reset-error',m);});
    var loginPanel=$('login-panel'),resetPanel=$('reset-panel');
    var forgot=$('forgot-password-toggle'),back=$('back-to-login');
    if(forgot)forgot.addEventListener('click',function(){
      if(loginPanel)loginPanel.hidden=true;
      if(resetPanel)resetPanel.hidden=false;
      if(authCaptcha)authCaptcha.reset();
      resetCaptcha.reset();
      var ri=$('reset-email'),ae=$('auth-email');
      if(ri&&ae&&ae.value.trim())ri.value=ae.value.trim();
      if(ri)ri.focus();
    });
    if(back)back.addEventListener('click',function(){
      if(resetPanel)resetPanel.hidden=true;
      if(loginPanel)loginPanel.hidden=false;
      resetCaptcha.reset();if(authCaptcha)authCaptcha.reset();
    });
    resetForm.addEventListener('submit',async function(event){
      event.preventDefault();
      var email=$('reset-email').value.trim(),code=$('reset-recovery-code').value.trim(),pw=$('reset-new-password').value;
      var submit=$('reset-submit'),errorBox=$('reset-error');
      if(errorBox)errorBox.hidden=true;
      if(!email||!code||!pw){showBoxError('reset-error','Enter your email, recovery code and a new password.');return;}
      if(pw.length<8){showBoxError('reset-error','New password must be at least 8 characters.');return;}
      if(!resetCaptcha.ready()){showBoxError('reset-error','Please tick the "I\'m not a robot" box to verify.');resetCaptcha.run();return;}
      if(submit)submit.disabled=true;
      try{
        var data=await resetPassword(email,code,pw,resetCaptcha.value());
        clearToken();currentUser=null;serverTokenBalance=null;setLoggedInUI(null);
        resetForm.hidden=true;
        var success=$('reset-success'),newCode=$('reset-recovery-code-new');
        if(newCode)newCode.textContent=data.recovery_code||'';
        if(success){success.hidden=false;success.scrollIntoView({block:'center'});}
      }catch(e){
        resetCaptcha.reset();
        showBoxError('reset-error',e.message||'Could not reset your password. Check your email and recovery code and try again.');
      }finally{if(submit)submit.disabled=false;}
    });
  }
  var genBtn=$('generate-recovery-code');
  if(genBtn)genBtn.addEventListener('click',async function(){
    var token=getToken();if(!token){location.href='login.html';return;}
    if(!confirm('Generate a new recovery code? Your old recovery code will stop working immediately.'))return;
    genBtn.disabled=true;var message=$('recovery-message');
    try{
      var data=await generateRecoveryCode(token);
      var panel=$('account-recovery-panel'),codeEl=$('account-recovery-code');
      if(codeEl)codeEl.textContent=data.recovery_code||'';
      if(panel){panel.hidden=false;panel.scrollIntoView({block:'center'});}
      if(message)message.hidden=true;
    }catch(e){
      if(e.kind==='unauthorized'){logOut('Your session ended — please log in again.');location.href='login.html';return;}
      if(message){message.textContent='Could not generate a recovery code: '+e.message;message.hidden=false;}
    }finally{genBtn.disabled=false;}
  });
  document.querySelectorAll('.logout-btn, #logout-button, #nav-logout').forEach(function(b){
    b.addEventListener('click',async function(){
      var token=getToken();b.disabled=true;
      try{if(token)await logoutRequest(token);}catch(e){/* clear locally regardless */}
      logOut();location.href='index.html';
    });
  });
  function showPlanMessage(html){
    var box=$('plan-message');
    if(box){box.innerHTML=html;box.hidden=false;box.scrollIntoView({block:'center'});}
    else alert(html.replace(/<[^>]+>/g,''));
  }
  document.querySelectorAll('.plan-btn[data-plan]').forEach(function(button){
    button.addEventListener('click',async function(event){
      if(event)event.preventDefault();
      var plan=button.getAttribute('data-plan'),token=getToken();
      if(!token||!currentUser){location.href='signup.html';return;}
      if(plan===currentUser.plan)return;
      var cost=planUpgradeCost(currentUser.plan,plan);
      var balance=serverTokenBalance===null?0:serverTokenBalance;
      if(cost>0&&balance<cost){
        showPlanMessage('<strong>Not enough tokens.</strong> Upgrading to '+planName(plan)+' costs '+cost+' tokens and your server balance is '+balance+'. <a href="tokens.html">Claim 10 complimentary tokens</a> (once every 7 days), then try again.');
        return;
      }
      if(cost>0&&!confirm('Upgrade to '+planName(plan)+' for '+cost+' tokens?\n\nYour token balance will go from '+balance+' to '+(balance-cost)+'. Billing is not active and no real payment is taken — tokens come from the weekly complimentary claim.'))return;
      if(cost===0&&!confirm('Downgrade to '+planName(plan)+'? Downgrades are free and no tokens are refunded.'))return;
      button.disabled=true;
      try{
        var data=await changePlan(token,plan);
        renderUser(userFrom(data));
        showPlanMessage('<strong>Plan changed to '+planName(plan)+'.</strong>'+(cost>0?' '+cost+' tokens were deducted; your balance is now '+(serverTokenBalance===null?'—':serverTokenBalance)+'.':' No tokens were charged.'));
      }catch(e){
        if(e.kind==='insufficient-tokens'){
          if(e.tokenBalance!==null)applyServerTokenBalance(e.tokenBalance);else refreshMe();
          showPlanMessage('<strong>Not enough tokens.</strong> '+escapeHtml(e.message)+' <a href="tokens.html">Claim 10 complimentary tokens</a> (once every 7 days), then try again.');
        }else if(e.kind==='unauthorized'){
          logOut('Your session ended — please log in again.');
          showPlanMessage('<strong>Log in again.</strong> Your session ended. <a href="login.html">Log in</a>');
        }else showPlanMessage('Could not change plan: '+escapeHtml(e.message));
      }finally{updatePlanButtons();}
    });
  });
  var claimButton=$('claim-tokens');
  if(claimButton)claimButton.addEventListener('click',async function(){
    var token=getToken(),message=$('claim-message');
    function showClaim(html){if(message){message.innerHTML=html;message.hidden=false;}}
    if(!token||!currentUser){showClaim('<strong>Log in first.</strong> <a href="login.html">Log in</a> or <a href="signup.html">sign up free</a> to claim tokens.');return;}
    claimButton.disabled=true;
    try{
      var data=await claimTokens(token);
      if(typeof data.token_balance==='number')applyServerTokenBalance(data.token_balance);
      var next=formatDateTime(data.next_claim_at);
      if(data.next_claim_at)claimButton.dataset.cooldownUntil=data.next_claim_at;
      showClaim('<strong>Claimed '+(typeof data.claimed==='number'?data.claimed:10)+' complimentary tokens.</strong> Your server balance is now '+(serverTokenBalance===null?'—':serverTokenBalance)+'.'+(next?' You can claim again after '+escapeHtml(next)+'.':''));
    }catch(e){
      if(e.tokenBalance!==null)applyServerTokenBalance(e.tokenBalance);
      if(e.kind==='cooldown'){
        var nextAt=formatDateTime(e.nextClaimAt);
        if(e.nextClaimAt)claimButton.dataset.cooldownUntil=e.nextClaimAt;
        showClaim('<strong>Already claimed.</strong> Complimentary tokens can be claimed once every 7 days.'+(nextAt?' You can claim again after '+escapeHtml(nextAt)+'.':' Please try again later.'));
      }else if(e.kind==='unauthorized'){
        logOut('Your session ended — please log in again.');
        showClaim('<strong>Log in again.</strong> Your session ended. <a href="login.html">Log in</a>');
      }else showClaim('Could not claim tokens: '+escapeHtml(e.message));
    }finally{
      if(!claimButton.dataset.cooldownUntil&&currentUser)claimButton.disabled=false;
    }
  });
  var homeForm=$('home-check-form');
  if(homeForm)homeForm.addEventListener('submit',function(event){
    event.preventDefault();
    var v=$('home-url-input').value.trim();
    if(v)location.href='scan.html?url='+encodeURIComponent(v);
  });
  var form=$('check-form');
  if(form){
    var input=$('url-input'),checkButton=$('check-button'),clearButton=$('clear-button');
    var loading=$('loading'),errorBox=$('error-box'),resultBox=$('result'),loginRequired=$('login-required');
    var showError=function(html){if(!errorBox)return;errorBox.innerHTML=html;errorBox.hidden=false;if(resultBox)resultBox.hidden=true;};
    var showResult=function(data,url,tokenUsed){
      var info=verdictInfo(data);
      if(errorBox)errorBox.hidden=true;
      if(resultBox)resultBox.hidden=false;
      var badge=$('verdict-badge');if(badge){badge.textContent=info.verdict;badge.className='badge badge-'+info.css;}
      var prob=$('probability-text');if(prob)prob.textContent=info.percent;
      var fill=$('risk-fill');if(fill){fill.style.width=info.probability===null?'0%':Math.round(info.probability*100)+'%';fill.className='risk-fill'+(info.css?' '+info.css:'');}
      var ru=$('result-url');if(ru)ru.textContent=url;
      var il=$('indicators-list');if(il)il.innerHTML=info.indicators.map(function(item){return'<li>'+escapeHtml(item)+'</li>';}).join('');
      var ds=$('decision-source');if(ds)ds.textContent=info.decisionSource;
      var mv=$('model-version');if(mv)mv.textContent=info.modelVersion;
      var usageEl=$('result-usage');
      if(usageEl)usageEl.textContent=(info.usage?'Usage: '+info.usage.used+' / '+info.usage.limit+' this month ('+info.usage.plan+(info.usage.is_early_bird?', Early Bird ×2':'')+') · '+info.usage.remaining+' left · resets '+info.usage.resets_on:'')+((tokenUsed||info.paidWithToken)?' · Paid with 1 token.':'')+(info.tokenBalance!==null?' · Token balance: '+info.tokenBalance+'.':'');
      addHistory(url,info);renderHistory();
    };
    var renderDomainInfo=function(d){
      var box=$('domain-info'),body=$('domain-info-body');if(!box||!body)return;
      box.hidden=false;
      if(!d||(!d.domain&&!d.registered_at&&!(d.ip_addresses||[]).length)){body.innerHTML='<p class="muted small">Domain information unavailable for this link.</p>';return;}
      var rows=[];
      var add=function(label,value){if(value)rows.push('<div class="domain-row"><span class="domain-label">'+escapeHtml(label)+'</span><span class="domain-value">'+escapeHtml(value)+'</span></div>');};
      add('Domain',d.domain);
      if(d.registered_at){
        var age=d.domain_age_days===null||d.domain_age_days===undefined?'':d.domain_age_days<365?' · only '+d.domain_age_days+' days old':' · '+Math.floor(d.domain_age_days/365)+' years old';
        add('Registered',d.registered_at+age);
      }
      add('Registrar',d.registrar);add('Country',d.country);
      add('IP address',(d.ip_addresses||[]).join(', '));
      add('Nameservers',(d.nameservers||[]).join(', '));
      var ssl=d.ssl||{};
      if(ssl.has_ssl)add('SSL certificate',(ssl.valid===false?'Present but does not verify':'Valid')+(ssl.issuer?' · '+ssl.issuer:'')+(ssl.expires_at?' · expires '+ssl.expires_at+(ssl.days_left!==null&&ssl.days_left!==undefined?' ('+ssl.days_left+' days left)':''):''));
      else if(ssl.has_ssl===false)add('SSL certificate','None found');
      var html=rows.join('');
      if((d.signals||[]).length)html+='<ul class="indicators domain-signals">'+d.signals.map(function(x){return'<li>'+escapeHtml(x)+'</li>';}).join('')+'</ul>';
      if(d.note)html+='<p class="muted small">'+escapeHtml(d.note)+'</p>';
      body.innerHTML=html||'<p class="muted small">Domain information unavailable for this link.</p>';
    };
    var loadDomainInfo=function(url,token){
      var box=$('domain-info'),body=$('domain-info-body');if(!box||!body)return;
      box.hidden=false;body.innerHTML='<p class="muted small">Loading domain information…</p>';
      fetchDomainInfo(url,token).then(renderDomainInfo).catch(function(){body.innerHTML='<p class="muted small">Domain information unavailable.</p>';});
    };
    var runCheck=async function(rawInput){
      var url=normalizeUrl(rawInput);
      if(!url){showError('Please paste a valid URL, for example <code>https://www.google.com/</code>.');return;}
      var token=getToken();
      if(!token){showError('<strong>Log in first.</strong> <a href="login.html">Log in</a> or <a href="signup.html">sign up free</a> to check URLs.');return;}
      var useTokenEl=$('use-token'),useToken=!!(useTokenEl&&useTokenEl.checked);
      if(useToken&&(serverTokenBalance===null||serverTokenBalance<1)){
        showError('You have no tokens available. <a href="tokens.html">Claim 10 complimentary tokens</a> on the Tokens page, or uncheck "Pay with 1 token".');
        refreshMe();return;
      }
      if(loading)loading.hidden=false;
      if(errorBox)errorBox.hidden=true;
      if(checkButton)checkButton.disabled=true;
      try{
        var data=await predictUrl(url,token,useToken);
        showResult(data,url,useToken);
        if(typeof data.token_balance==='number')applyServerTokenBalance(data.token_balance);
        else if(useToken)refreshMe();
        loadDomainInfo(url,token);
        if(data.usage&&currentUser){currentUser.used_this_month=data.usage.used;currentUser.remaining_this_month=data.usage.remaining;updateUsage(currentUser);}
      }catch(e){
        if(e.kind==='offline')showError('<strong>Backend offline.</strong> The PhishGuard backend could not be reached, so no verdict is shown. Please try again shortly.');
        else if(e.kind==='no-token'||e.kind==='unauthorized'){logOut('Your session ended — please log in again.');showError('<strong>Log in again.</strong> Your session ended or was revoked. <a href="login.html">Log in</a>');}
        else if(e.kind==='insufficient-tokens'){showError('<strong>Not enough tokens.</strong> '+escapeHtml(e.message)+'<br><a href="tokens.html">Claim 10 complimentary tokens</a> (once every 7 days), or uncheck "Pay with 1 token".');if(e.tokenBalance!==null)applyServerTokenBalance(e.tokenBalance);else refreshMe();}
        else if(e.kind==='limit'){showError('<strong>Monthly limit reached.</strong> '+escapeHtml(e.message)+'<br>Tick "Pay with 1 token" on this page to keep checking with a token, upgrade on the <a href="pricing.html">Pricing page</a>, or wait for next month.');refreshMe();}
        else if(e.kind==='invalid')showError('That URL was rejected by the backend. Check the spelling and try again.');
        else if(e.kind==='model')showError('<strong>Model not loaded.</strong> The backend is running but has no model file.');
        else showError('Something went wrong talking to the backend ('+escapeHtml(e.message)+'). Please try again.');
      }finally{
        if(loading)loading.hidden=true;
        if(checkButton&&currentUser)checkButton.disabled=currentUser.used_this_month>=currentUser.monthly_limit&&!canCheckWithToken();
        else if(checkButton)checkButton.disabled=false;
      }
    };
    form.addEventListener('submit',function(event){event.preventDefault();runCheck(input.value);});
    var useTokenBox=$('use-token');
    if(useTokenBox)useTokenBox.addEventListener('change',function(){if(currentUser)updateUsage(currentUser);});
    if(clearButton)clearButton.addEventListener('click',function(){input.value='';if(resultBox)resultBox.hidden=true;if(errorBox)errorBox.hidden=true;input.focus();});
    document.querySelectorAll('.demo-btn').forEach(function(button){button.addEventListener('click',function(){input.value=button.getAttribute('data-url');runCheck(button.getAttribute('data-url'));});});
    var q=new URLSearchParams(location.search);
    if(q.get('url')){input.value=q.get('url');runCheck(q.get('url'));}
    if(!getToken()&&loginRequired)loginRequired.hidden=false;
  }

  if(page==='admin'){
    var adminLoading=$('admin-loading'),adminError=$('admin-error'),adminContent=$('admin-content');
    var showAdminError=function(html){if(adminLoading)adminLoading.hidden=true;if(adminContent)adminContent.hidden=true;if(adminError){adminError.innerHTML=html;adminError.hidden=false;}};
    var fmtDate=function(v){if(!v)return '—';var d=new Date(v);return isNaN(d.getTime())?String(v):d.toLocaleString();};
    var verdictBadge=function(v){var css=v==='Phishing'?'phishing':v==='Suspicious'?'suspicious':'safe';return '<span class="badge badge-'+css+' admin-badge">'+escapeHtml(v||'—')+'</span>';};
    var adminToken=getToken();
    if(!adminToken){
      showAdminError('<strong>Log in first.</strong> Admin dashboard dekhne ke liye pehle <a href="login.html">log in</a> karo.');
    }else{
      fetchAdminOverview(adminToken).then(function(data){
        if(adminLoading)adminLoading.hidden=true;
        if(adminError)adminError.hidden=true;
        if(adminContent)adminContent.hidden=false;
        var totals=data.totals||{};
        var setText=function(id,v){var el=$(id);if(el)el.textContent=(v===undefined||v===null)?'—':String(v);};
        setText('admin-total-users',totals.users);
        setText('admin-scans-month',totals.scans_this_month);
        setText('admin-scans-total',totals.scans_total);
        setText('admin-month',data.month);
        var usersBody=$('admin-users-body');
        if(usersBody){
          var users=data.users||[];
          usersBody.innerHTML=users.length?users.map(function(u){
            return '<tr><td>'+escapeHtml(u.email)+'</td><td>'+escapeHtml(planName(u.plan))+(u.is_early_bird?' (Early Bird)':'')+'</td><td>'+escapeHtml(u.token_balance)+'</td><td>'+escapeHtml(u.scans_this_month)+'</td><td>'+escapeHtml(u.scans_total)+'</td><td>'+escapeHtml(fmtDate(u.last_login_at))+'</td><td>'+escapeHtml(fmtDate(u.created_at))+'</td></tr>';
          }).join(''):'<tr><td colspan="7" class="muted">Abhi koi user nahi hai.</td></tr>';
        }
        var actBody=$('admin-activity-body');
        if(actBody){
          var acts=data.recent_activity||[];
          actBody.innerHTML=acts.length?acts.map(function(a){
            var pct=(typeof a.score==='number')?Math.round(a.score*100)+'%':'—';
            return '<tr><td>'+escapeHtml(a.email)+'</td><td>'+escapeHtml(a.domain)+'</td><td>'+verdictBadge(a.verdict)+'</td><td>'+escapeHtml(pct)+'</td><td>'+escapeHtml(a.source)+'</td><td>'+escapeHtml(fmtDate(a.created_at))+'</td></tr>';
          }).join(''):'<tr><td colspan="6" class="muted">Abhi koi scan activity nahi hai.</td></tr>';
        }
      }).catch(function(e){
        if(e&&e.status===403)showAdminError('<strong>admin access nahi hai.</strong> Ye dashboard sirf admin account ke liye hai. Agar tum admin ho to usi email se log in karo jo server par admin set hai.');
        else if(e&&e.status===401)showAdminError('<strong>Log in again.</strong> Session khatam ho gaya hai — <a href="login.html">dobara log in</a> karo.');
        else showAdminError('<strong>Admin data load nahi ho saka.</strong> '+escapeHtml((e&&e.message)||'Backend se rabta nahi ho saka.')+' Thodi dair baad dobara try karo.');
      });
    }
  }
  renderTokens();renderHistory();checkBackendHealth().then(setStatus);refreshMe();
});
}
if(typeof module!=='undefined'&&module.exports){
  module.exports={normalizeUrl:normalizeUrl,verdictFor:verdictFor,verdictInfo:verdictInfo,monthlyLimit:monthlyLimit,PLANS:PLANS,PLAN_TOKEN_COSTS:PLAN_TOKEN_COSTS,planUpgradeCost:planUpgradeCost,getHistory:getHistory,addHistory:addHistory,signup:signup,login:login,logoutRequest:logoutRequest,fetchMe:fetchMe,changePlan:changePlan,claimTokens:claimTokens,generateRecoveryCode:generateRecoveryCode,resetPassword:resetPassword,predictUrl:predictUrl,fetchDomainInfo:fetchDomainInfo,fetchAdminOverview:fetchAdminOverview,checkBackendHealth:checkBackendHealth,API_BASE_URL:API_BASE_URL};
}
