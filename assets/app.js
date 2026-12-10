/* Mini CTF 0xSheets : logique du jeu. Tout reste dans le navigateur. */
(function () {
'use strict';
var CFG = window.CTF_CONFIG || {}, I18N = window.CTF_I18N, X = window.CTFX;
var $ = function (s, r) { return (r || document).querySelector(s); };
var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
var esc = X.esc;

/* ---------------- données des épreuves ---------------- */
var SALT = '0xsheets-ctf:';
var CH = [
  { id: 'web', pts: 100, diff: 1, hash: '33351215cf234ce260c8eef20c3ce98e266ddb5175cf6a059939a0712c1581d7',
    files: [] },
  { id: 'crypto', pts: 150, diff: 2, hash: 'ddb9d003f59ae585dc3528149d149d8882c7de6f22547c6f1ab9fd077dd8f548',
    files: [['chall/crypto/intercept.txt', 'intercept.txt']] },
  { id: 'stego', pts: 200, diff: 3, hash: '12e49c3afbd53d5db99e802acf2b9192e1e1451e1a15902885f3243776ff7e56',
    files: [['chall/stego/sunset.png', 'sunset.png']] },
  { id: 'forensics', pts: 250, diff: 4, hash: '37c20997a63ca37dd67ef6f99bb807ba6162934898ab1ad70091d78832466119',
    files: [['chall/forensics/capture.pcap', 'capture.pcap']] },
  { id: 'reverse', pts: 300, diff: 5, hash: 'fe06682f0bf03614109c91036970c314a96592d2f327d201c94dbde4d51d2b0f',
    files: [['chall/reverse/licensecheck.min.js', 'licensecheck.min.js']] }
];
var BYID = {}; CH.forEach(function (c, i) { c.idx = i; BYID[c.id] = c; });
var TOTAL = 1000;
var HINT_COST = [0.1, 0.2, 0.4];  // part des points retirée par chaque indice
var CRYPTO_CT = 'ZH54a20KcgoFBQpoaXhvZG18aGsKa3x+f215ZHNzCgUFCkRaWlhMTApaSFtYEAoaQWxRQRpPdR5LW3VPGk0bGXUeTxl1SxpNdVpPRklNGlcKBQUKRUJPSwpEWU1YTwpPWERbXEte';
var REV_MIN = 'function _0x4c1c(_0xa){if(_0xa.length!==0x17)return!0x1;const _0xb=[0x53,0xf9,0x3d,0xe0,0xf7,0x5e,0x1a,0x65,0xc5,0x36,0xe3,0x2e,0xa4,0x04,0xdd,0xf3,0x0a,0x41,0x2d,0x1a,0xfb,0xe1,0x0c];for(let _0xc=0x0;_0xc<_0xa.length;_0xc++){let _0xd=_0xa.charCodeAt(_0xc);_0xd^=0x5a+0xd*_0xc&0xff;_0xd=(_0xd<<0x3|_0xd>>>0x5)&0xff;_0xd=_0xd+_0xc*_0xc&0xff;if(_0xd!==_0xb[_0xc])return!0x1;}return!0x0;}';
var REV_PRETTY = [
  'function _0x4c1c(_0xa) {',
  '  if (_0xa.length !== 0x17) return !0x1;',
  '  const _0xb = [0x53, 0xf9, 0x3d, 0xe0, 0xf7, 0x5e, 0x1a, 0x65,',
  '                0xc5, 0x36, 0xe3, 0x2e, 0xa4, 0x04, 0xdd, 0xf3,',
  '                0x0a, 0x41, 0x2d, 0x1a, 0xfb, 0xe1, 0x0c];',
  '  for (let _0xc = 0x0; _0xc < _0xa.length; _0xc++) {',
  '    let _0xd = _0xa.charCodeAt(_0xc);',
  '    _0xd ^= 0x5a + 0xd * _0xc & 0xff;',
  '    _0xd = (_0xd << 0x3 | _0xd >>> 0x5) & 0xff;',
  '    _0xd = _0xd + _0xc * _0xc & 0xff;',
  '    if (_0xd !== _0xb[_0xc]) return !0x1;',
  '  }',
  '  return !0x0;',
  '}'
].join('\n');
/* la fonction est exposée pour la console, comme dans un vrai bundle */
window._0x4c1c = new Function('return ' + REV_MIN)();

var ICONS = {
  web: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" fill="none" stroke="currentColor" stroke-width="2"/></svg>',
  crypto: '<svg viewBox="0 0 24 24"><rect x="4" y="10" width="16" height="11" rx="2.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 10V7a4 4 0 018 0v3" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="12" cy="15.5" r="1.6" fill="currentColor"/></svg>',
  stego: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2.5" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="9" cy="9.5" r="2" fill="currentColor"/><path d="M4 18l5-5 4 4 3-3 4 4" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>',
  forensics: '<svg viewBox="0 0 24 24"><circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M15.5 15.5L21 21" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/><path d="M7 11h2l1-3 2 6 1-3h1" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></svg>',
  reverse: '<svg viewBox="0 0 24 24"><path d="M8 7l-5 5 5 5M16 7l5 5-5 5M14 4l-4 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
};
var DL = '<svg viewBox="0 0 24 24"><path d="M12 4v11M7 10l5 5 5-5M5 20h14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
var COLORS = { web: '#4cc9ff', crypto: '#b18cff', stego: '#ff6fb5', forensics: '#ff9f43', reverse: '#8dff6a' };

/* ---------------- langue ---------------- */
var LS_LANG = 'ctf06-lang', LS = 'ctf06-state';
var lang = /^#en\b/.test(location.hash) ? 'en' : (/^#fr\b/.test(location.hash) ? 'fr' : (store(LS_LANG) || ((navigator.language || 'fr').slice(0, 2) === 'fr' ? 'fr' : 'en')));
function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } }
function t(k, vars) {
  var s = I18N[lang][k]; if (s === undefined) s = I18N.fr[k]; if (s === undefined) return k;
  if (vars && typeof s === 'string') s = s.replace(/\{(\w+)\}/g, function (_, v) { return vars[v] !== undefined ? vars[v] : ''; });
  return s;
}
function chT(id) { return I18N[lang].ch[id]; }
function nf(n) { return n.toLocaleString(lang === 'fr' ? 'fr-FR' : 'en-US'); }
function applyLang() {
  document.documentElement.lang = lang;
  $$('[data-i]').forEach(function (el) {
    var v = t(el.dataset.i);
    if (el.hasAttribute('data-html') || /<em>|<code>|<b>|<kbd>/.test(v)) el.innerHTML = v; else el.textContent = v;
  });
  $$('[data-ph]').forEach(function (el) { el.placeholder = t(el.dataset.ph); });
  $$('[data-brand]').forEach(function (el) { el.textContent = (CFG.shop && CFG.shop.brand) || '0xSheets'; });
  $('#langBtn').textContent = lang === 'fr' ? 'EN' : 'FR';
  $('#langBtn').setAttribute('aria-label', lang === 'fr' ? 'Switch to English' : 'Passer en français');
}

/* ---------------- état ---------------- */
var S = load();
function load() { try { var s = JSON.parse(store(LS)); if (s && s.runs) return s; } catch (e) {} return { runs: [], cur: null }; }
function save() { store(LS, JSON.stringify(S)); }
function run() { for (var i = 0; i < S.runs.length; i++) if (S.runs[i].id === S.cur) return S.runs[i]; return null; }
function solvedCount(r) { return r ? Object.keys(r.solved).length : 0; }
function scoreOf(r) { var s = 0; if (r) for (var k in r.solved) s += r.solved[k].pts; return s; }
function hintsOf(r) { var s = 0; if (r) for (var k in r.hp) s += r.hp[k]; return s; }
function elapsed(r) { if (!r) return 0; return Math.max(0, ((r.end || Date.now()) - r.start) / 1000); }
function fmtTime(sec) {
  sec = Math.floor(sec); var h = Math.floor(sec / 3600), m = Math.floor(sec / 60) % 60, s = sec % 60;
  return (h ? h + ':' + ('0' + m).slice(-2) : ('0' + m).slice(-2)) + ':' + ('0' + s).slice(-2);
}
function rankIdx(score, n) {
  if (n === 5 && score >= 900) return 5;
  if (score >= 750) return 4; if (score >= 450) return 3; if (score >= 200) return 2; if (score > 0) return 1; return 0;
}
function hintPenalty(c, n) { var p = 0; for (var i = 0; i < n; i++) p += HINT_COST[i]; return Math.round(c.pts * p); }
function hintStepCost(c, i) { return Math.round(c.pts * HINT_COST[i]); }
function newId() { var a = new Uint8Array(4); (window.crypto || {}).getRandomValues ? crypto.getRandomValues(a) : a.forEach(function (_, i) { a[i] = Math.random() * 256; }); return X.toHex(a).toUpperCase(); }

function startRun(pseudo) {
  pseudo = pseudo.trim().slice(0, 20);
  if (!pseudo) return;
  var ex = S.runs.filter(function (r) { return r.pseudo.toLowerCase() === pseudo.toLowerCase() && !r.end; })[0];
  if (ex) { S.cur = ex.id; }
  else {
    var r = { id: newId(), pseudo: pseudo, start: Date.now(), end: null, solved: {}, hp: {}, hv: {} };
    S.runs.push(r); S.cur = r.id;
  }
  save(); renderAll();
  $('#board').scrollIntoView({ behavior: 'smooth' });
}

/* ---------------- accueil ---------------- */
function renderHome() {
  var r = run(), rs = $('#resume');
  if (r && !r.end) {
    rs.hidden = false;
    rs.innerHTML = t('resume_txt', { p: esc(r.pseudo), n: solvedCount(r) }) + ' <button type="button" class="link" id="resumeGo">' + t('resume_go') + '</button>';
    $('#resumeGo').onclick = function () { $('#board').scrollIntoView({ behavior: 'smooth' }); };
  } else rs.hidden = true;
}
var termTimer;
function typeTerm() {
  clearTimeout(termTimer);
  var segs = t('term'), pre = $('#termTxt'), si = 0, ci = 0, html = '';
  var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  function cls(c) { return c ? '<span class="' + c + '">' : '<span>'; }
  if (reduce) { pre.innerHTML = segs.map(function (s) { return cls(s[0]) + esc(s[1]) + '</span>'; }).join('') + '<span class="cur"></span>'; return; }
  (function step() {
    if (si >= segs.length) { pre.innerHTML = html + '<span class="cur"></span>'; return; }
    var s = segs[si], fast = s[0] !== '' && s[0] !== 'p';
    ci += fast ? 4 : 1;
    var cur = html + cls(s[0]) + esc(s[1].slice(0, ci)) + '</span>';
    pre.innerHTML = cur + '<span class="cur"></span>';
    if (ci >= s[1].length) { html += cls(s[0]) + esc(s[1]) + '</span>'; si++; ci = 0; }
    termTimer = setTimeout(step, fast ? 12 : 38);
  })();
}

/* ---------------- tableau des épreuves ---------------- */
function renderBoard() {
  var r = run();
  $('#cards').innerHTML = CH.map(function (c) {
    var T = chT(c.id), sv = r && r.solved[c.id];
    var dots = ''; for (var i = 1; i <= 5; i++) dots += '<i class="' + (i <= c.diff ? 'on' : '') + '"></i>';
    return '<button type="button" class="cc' + (sv ? ' solved' : '') + '" data-c="' + c.id + '">' +
      (sv ? '<span class="stamp">✓ ' + t('solved_on') + '</span>' : '') +
      '<span class="ic">' + ICONS[c.id] + '</span><span class="cat">' + T.cat + ' · ' + t('diff')[c.diff] + '</span>' +
      '<h3>' + T.title + '</h3><p>' + T.teaser + '</p>' +
      '<span class="foot2"><span class="dots">' + dots + '</span><span class="pts">' + (sv ? '+' + sv.pts : c.pts) + ' <small>' + t('pts') + '</small></span></span></button>';
  }).join('');
  $$('#cards .cc').forEach(function (b) { b.onclick = function () { openChal(b.dataset.c); }; });
  var n = solvedCount(r), s = scoreOf(r);
  $('#progBar').style.width = (s / TOTAL * 100) + '%';
  $('#progTxt').textContent = t('prog', { n: n, s: nf(s) });
}

/* ---------------- HUD ---------------- */
var lastScore = null;
function renderHud() {
  var r = run();
  $('#hud').hidden = !r;
  if (!r) return;
  $('#hudName').textContent = r.pseudo;
  var s = scoreOf(r);
  $('#hudScore').textContent = nf(s);
  if (lastScore !== null && s !== lastScore) { var b = $('#hudScore'); b.classList.remove('bump'); void b.offsetWidth; b.classList.add('bump'); }
  lastScore = s;
  $('#hudFlags').textContent = solvedCount(r) + '/5';
  $('#hudTime').textContent = fmtTime(elapsed(r));
}
setInterval(function () { var r = run(); if (r && !r.end) $('#hudTime').textContent = fmtTime(elapsed(r)); }, 1000);

/* ---------------- vue d'une épreuve ---------------- */
var curC = null;
function openChal(id) {
  if (!run()) {
    toast(lang === 'fr' ? 'Choisis d\'abord un pseudo pour lancer la partie.' : 'Pick a handle first to start the game.');
    $('#home').scrollIntoView({ behavior: 'smooth' });
    setTimeout(function () { $('#pseudo').focus(); }, 400);
    return;
  }
  curC = BYID[id];
  $('#home').hidden = $('#board').hidden = $('#score').hidden = true;
  $('#chal').hidden = false;
  $('#chal').dataset.c = id;
  renderChal(true);
  window.scrollTo(0, 0);
  try { history.replaceState(null, '', '#' + (lang === 'en' ? 'en-' : '') + id); } catch (e) {}
}
function closeChal() {
  curC = null;
  $('#chal').hidden = true;
  $('#home').hidden = $('#board').hidden = $('#score').hidden = false;
  try { history.replaceState(null, '', lang === 'en' ? '#en' : location.pathname + location.search); } catch (e) {}
  renderAll();
  $('#board').scrollIntoView();
}
function renderChal(fresh) {
  var c = curC, T = chT(c.id), r = run(), sv = r.solved[c.id];
  $('#cTag').textContent = T.cat;
  $('#cTitle').textContent = T.title;
  $('#cMeta').innerHTML = t('diff')[c.diff] + ' · <b>' + c.pts + ' ' + t('pts') + '</b>' + (sv ? ' · <span style="color:var(--ok)">✓ +' + sv.pts + '</span>' : '');
  $('#cStory').textContent = T.story;
  $('#cGoal').textContent = T.goal;
  $('#cFiles').innerHTML = c.files.map(function (f) { return '<a href="' + f[0] + '" download="' + f[1] + '">' + DL + f[1] + '</a>'; }).join('');
  renderHints();
  var ff = $('#flagF');
  ff.classList.toggle('done', !!sv);
  if (fresh) { $('#flagIn').value = sv ? sv.flag || '' : ''; setMsg('', ''); }
  if (sv && fresh) setMsg(t('flag_already'), 'ok', true);
  if (fresh) renderPlay();
}
function renderHints() {
  var c = curC, T = chT(c.id), r = run(), seen = r.hv[c.id] || 0, sv = r.solved[c.id];
  $('#cHints').innerHTML = T.hints.map(function (h, i) {
    var open = i < seen, locked = i > seen;
    var lab = open ? t('hint_seen') : sv ? t('hint_free') : t('hint_cost', { p: hintStepCost(c, i) });
    return '<div class="hint' + (open ? ' open' : '') + (locked ? ' locked' : '') + '"><button type="button" data-h="' + i + '"' + (locked ? ' disabled' : '') + '><span>' + (open ? '▾ ' : '▸ ') + t('hint_n', { n: i + 1 }) + '</span><small>' + lab + '</small></button>' +
      (open ? '<p class="ht">' + esc(h) + '</p>' : '') + '</div>';
  }).join('');
  $$('#cHints button').forEach(function (b) {
    b.onclick = function () {
      var i = +b.dataset.h, r = run(), seen = r.hv[c.id] || 0;
      if (i !== seen) return;
      if (!r.solved[c.id] && !confirm(t('hint_confirm', { n: i + 1, p: hintStepCost(c, i) }))) return;
      r.hv[c.id] = seen + 1;
      if (!r.solved[c.id]) r.hp[c.id] = (r.hp[c.id] || 0) + 1;
      save(); renderHints(); renderHud();
    };
  });
}
function setMsg(m, cls, html) { var p = $('#flagMsg'); p.className = 'fmsg ' + (cls || ''); if (html) p.innerHTML = m; else p.textContent = m; }

function normFlag(s) { return s.replace(/\s+/g, '').toLowerCase(); }
function hashFlag(id, f) { return X.sha256(SALT + id + ':' + f); }
function checkAny(f) {
  return Promise.all(CH.map(function (c) { return hashFlag(c.id, f).then(function (h) { return h === c.hash ? c.id : null; }); }))
    .then(function (a) { return a.filter(Boolean)[0] || null; });
}
$('#flagF').addEventListener('submit', function (e) {
  e.preventDefault();
  var c = curC, r = run(); if (!c || !r) return;
  var raw = $('#flagIn').value, f = normFlag(raw);
  if (!f) return;
  var cands = [f]; if (!/^0xs\{.*\}$/.test(f)) cands.push('0xs{' + f.replace(/^\{|\}$/g, '') + '}');
  Promise.all(cands.map(function (x) { return hashFlag(c.id, x); })).then(function (hs) {
    var hit = hs.indexOf(c.hash);
    if (hit >= 0) return solve(c, raw.trim());
    return checkAny(cands[cands.length - 1]).then(function (other) {
      var ff = $('#flagF'); ff.classList.remove('shake'); void ff.offsetWidth; ff.classList.add('shake');
      if (other) setMsg(t('flag_other'), 'warn');
      else if (!/^0xs\{.+\}$/.test(f)) setMsg(t('flag_fmt'), 'bad');
      else setMsg(t('flag_bad'), 'bad');
    });
  });
});
function solve(c, flag) {
  var r = run();
  if (r.solved[c.id]) { setMsg(t('flag_already'), 'ok'); return; }
  var pts = c.pts - hintPenalty(c, r.hp[c.id] || 0);
  r.solved[c.id] = { t: Date.now(), pts: pts, flag: flag };
  var all = solvedCount(r) === 5;
  if (all) r.end = Date.now();
  save();
  var nxt = CH.filter(function (x) { return !r.solved[x.id]; })[0];
  setMsg(t('flag_ok', { p: pts }) + (nxt ? ' <button type="button" class="link" id="nextBtn">' + t('next') + '</button>' : ''), 'ok', true);
  if (nxt) $('#nextBtn').onclick = function () { openChal(nxt.id); };
  renderChal(false); renderHud();
  burst(COLORS[c.id]);
  toast(t('toast_solve', { c: chT(c.id).cat, p: pts }), true);
  if (all) setTimeout(function () { burst('#ffcf3f'); toast(t('toast_all'), true); }, 900);
}

/* ---------------- terrains de jeu ---------------- */
function renderPlay() {
  var c = curC, body = $('#pBody'), tools = $('#pTools');
  tools.innerHTML = ''; body.innerHTML = '';
  var at = $('#atelier');
  at.open = c.id === 'crypto' || c.id === 'forensics';
  if (atState.c !== c.id) { atState.c = c.id; setAtelier(c.id === 'crypto' ? CRYPTO_CT : '', []); }
  ({ web: playWeb, crypto: playCrypto, stego: playStego, forensics: playForensics, reverse: playReverse })[c.id](body, tools);
}
function btn(label, fn, cls) { var b = document.createElement('button'); b.type = 'button'; b.className = cls || 'ghost sm'; b.textContent = label; b.onclick = fn; return b; }

function webDir() { return location.pathname.replace(/[^/]*$/, '') + 'chall/web/'; }
function playWeb(body, tools) {
  $('#pTitle').textContent = t('web_title');
  var src = 'chall/web/index.html' + (lang === 'en' ? '#en' : '');
  body.innerHTML = '<div class="urlbar"><span>🔒</span><b id="wUrl">intranet.compta-co.local/</b></div><iframe class="frame" id="wFrame" title="Intranet" src="' + src + '"></iframe><p class="tipbox">' + t('web_tip') + '</p>';
  var fr = $('#wFrame');
  fr.addEventListener('load', function () {
    try { $('#wUrl').textContent = 'intranet.compta-co.local/' + fr.contentWindow.location.pathname.split('/').pop(); } catch (e) {}
  });
  tools.appendChild(btn('↻', function () { try { fr.contentWindow.location.reload(); } catch (e) { fr.src = src; } }));
  tools.appendChild(btn(t('web_reset'), function () {
    document.cookie = 'session=; max-age=0; path=' + webDir();
    fr.src = src; toast(t('web_cleared'));
  }));
  var a = document.createElement('a'); a.className = 'ghost sm'; a.href = src; a.target = '_blank'; a.rel = 'noopener'; a.textContent = t('web_open') + ' ↗';
  tools.appendChild(a);
}

function playCrypto(body, tools) {
  $('#pTitle').textContent = t('crypto_title');
  var lines = CRYPTO_CT.match(/.{1,64}/g).join('\n');
  body.innerHTML = '<pre class="intercept">-----BEGIN INTERCEPT-----\n' + lines + '\n-----END INTERCEPT-----</pre>';
  tools.appendChild(btn(t('crypto_send'), function () { setAtelier(CRYPTO_CT, atState.recipe); $('#atelier').open = true; $('#atelier').scrollIntoView({ behavior: 'smooth', block: 'start' }); }));
}

var stegCache = null;
function playStego(body) {
  $('#pTitle').textContent = t('stego_title');
  body.innerHTML = '<div class="stegwrap"><canvas id="stegC" class="stegimg" width="960" height="540"></canvas>' +
    '<div class="stegctl"><span class="lbl">' + t('st_view') + '</span><div class="chips" id="stMode"><button type="button" data-m="n" class="on">' + t('st_normal') + '</button><button type="button" data-m="0">R</button><button type="button" data-m="1">G</button><button type="button" data-m="2">B</button></div>' +
    '<span class="lbl">' + t('st_plane') + '</span><div class="chips planes" id="stPlane">' + [7, 6, 5, 4, 3, 2, 1, 0].map(function (b) { return '<button type="button" data-b="' + b + '"' + (b === 7 ? ' class="on"' : '') + '>' + b + '</button>'; }).join('') + '</div></div>' +
    '<div><p class="lbl">' + t('st_meta') + '</p><dl class="meta" id="stMeta"><dt>…</dt><dd>' + t('st_loading') + '</dd></dl><p class="chunks" id="stChunks"></p></div></div>';
  var mode = 'n', plane = 7;
  function draw() {
    if (!stegCache) return;
    var cv = $('#stegC'); if (!cv) return;
    var ctx = cv.getContext('2d'), src = stegCache.data;
    if (mode === 'n') { ctx.putImageData(src, 0, 0); return; }
    var out = ctx.createImageData(src.width, src.height), ch = +mode, d = src.data, o = out.data, bit = 1 << plane;
    var tint = [[255, 90, 110], [90, 255, 150], [90, 170, 255]][ch];
    for (var i = 0; i < d.length; i += 4) {
      var on = d[i + ch] & bit;
      o[i] = on ? tint[0] : 0; o[i + 1] = on ? tint[1] : 0; o[i + 2] = on ? tint[2] : 0; o[i + 3] = 255;
    }
    ctx.putImageData(out, 0, 0);
  }
  $$('#stMode button').forEach(function (b) { b.onclick = function () { mode = b.dataset.m; $$('#stMode button').forEach(function (x) { x.classList.toggle('on', x === b); }); draw(); }; });
  $$('#stPlane button').forEach(function (b) { b.onclick = function () { plane = +b.dataset.b; if (mode === 'n') { mode = '0'; $$('#stMode button').forEach(function (x) { x.classList.toggle('on', x.dataset.m === '0'); }); } $$('#stPlane button').forEach(function (x) { x.classList.toggle('on', x === b); }); draw(); }; });
  function showMeta() {
    var m = stegCache.meta;
    if (!m) { $('#stMeta').innerHTML = ''; return; }
    $('#stMeta').innerHTML = m.text.map(function (kv) { return '<dt>' + esc(kv[0]) + '</dt><dd>' + esc(kv[1]) + '</dd>'; }).join('') + '<dt>' + (lang === 'fr' ? 'Taille' : 'Size') + '</dt><dd>' + nf(m.size) + ' ' + (lang === 'fr' ? 'octets' : 'bytes') + '</dd>';
    $('#stChunks').textContent = t('st_chunks', { c: m.chunks.join(' · ') });
  }
  if (stegCache) { draw(); showMeta(); return; }
  fetch('chall/stego/sunset.png').then(function (r) { return r.arrayBuffer(); }).then(function (buf) {
    var meta = X.parsePng(buf);
    var url = URL.createObjectURL(new Blob([buf], { type: 'image/png' }));
    var img = new Image();
    img.onload = function () {
      var c = document.createElement('canvas'); c.width = img.width; c.height = img.height;
      var x = c.getContext('2d'); x.drawImage(img, 0, 0);
      stegCache = { data: x.getImageData(0, 0, img.width, img.height), meta: meta };
      draw(); showMeta();
    };
    img.src = url;
  }).catch(function () {
    $('#stMeta').innerHTML = '<dd>' + (lang === 'fr' ? 'Impossible de lire l\'image ici (ouvre le site via un serveur web ou GitHub Pages).' : 'Cannot read the image here (open the site through a web server or GitHub Pages).') + '</dd>';
  });
}

var pcap = null;
function playForensics(body, tools) {
  $('#pTitle').textContent = t('for_title');
  body.innerHTML = '<div class="pfilter"><input id="pf" spellcheck="false" placeholder="' + esc(t('for_filter')) + '"><div class="chips" id="pfc"><button type="button">dns</button><button type="button">http</button><button type="button">tcp</button><button type="button">udp</button><button type="button">×</button></div><span class="pcount" id="pcount"></span></div>' +
    '<div class="ptable"><table><thead><tr><th>' + t('th_no') + '</th><th>' + t('th_time') + '</th><th>' + t('th_src') + '</th><th>' + t('th_dst') + '</th><th>' + t('th_proto') + '</th><th>' + t('th_info') + '</th></tr></thead><tbody id="pbody"></tbody></table></div>' +
    '<div class="pdetail"><pre class="code" id="pdet">' + t('for_pick') + '</pre><pre class="code" id="phex"></pre></div>';
  var shown = [];
  tools.appendChild(btn(t('for_copy'), function () { copy(shown.map(function (p) { return p.info; }).join('\n')); }));
  tools.appendChild(btn(t('for_send'), function () {
    setAtelier(shown.map(function (p) { return p.qname || p.info; }).join('\n'), atState.recipe);
    $('#atelier').open = true; $('#atelier').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }));
  function draw() {
    var f = X.makeFilter($('#pf').value);
    $('#pf').classList.toggle('badf', !f);
    if (!f) { $('#pcount').textContent = t('for_bad'); return; }
    shown = pcap.filter(f);
    $('#pcount').textContent = t('for_count', { n: shown.length, t: pcap.length });
    $('#pbody').innerHTML = shown.map(function (p) {
      var cls = 'p-' + (p.proto === 'DNS' ? 'dns' : p.proto === 'HTTP' ? 'http' : p.proto.indexOf('TLS') === 0 ? 'tls' : 'tcp') + (p.dns && p.dns.rcode === 3 ? ' nx' : '');
      return '<tr class="' + cls + '" data-n="' + p.no + '"><td>' + p.no + '</td><td>' + p.t.toFixed(3) + '</td><td>' + p.src + '</td><td>' + p.dst + '</td><td>' + p.proto + '</td><td>' + esc(p.info) + '</td></tr>';
    }).join('');
  }
  $('#pbody').onclick = function (e) {
    var tr = e.target.closest('tr'); if (!tr) return;
    $$('#pbody tr.sel').forEach(function (x) { x.classList.remove('sel'); }); tr.classList.add('sel');
    var p = pcap[+tr.dataset.n - 1];
    $('#pdet').textContent = 'Frame ' + p.no + ': ' + p.len + ' bytes\n' + p.layers.join('\n');
    $('#phex').textContent = X.hexdump(p.raw);
  };
  var tmr;
  $('#pf').oninput = function () { clearTimeout(tmr); tmr = setTimeout(draw, 120); };
  $$('#pfc button').forEach(function (b) { b.onclick = function () { $('#pf').value = b.textContent === '×' ? '' : b.textContent; draw(); }; });
  if (pcap) { draw(); return; }
  $('#pcount').textContent = '…';
  fetch('chall/forensics/capture.pcap').then(function (r) { return r.arrayBuffer(); }).then(function (buf) { pcap = X.parsePcap(buf); draw(); })
    .catch(function () { $('#pdet').textContent = lang === 'fr' ? 'Impossible de lire la capture ici (ouvre le site via un serveur web ou GitHub Pages).' : 'Cannot read the capture here (open the site through a web server or GitHub Pages).'; });
}

function hl(code) {
  return esc(code)
    .replace(/\b(function|return|const|let|for|if)\b/g, '<span class="k">$1</span>')
    .replace(/\b(0x[0-9a-f]+)\b/gi, '<span class="n">$1</span>')
    .replace(/(_0x4c1c|charCodeAt)/g, '<span class="f">$1</span>');
}
function playReverse(body, tools) {
  $('#pTitle').textContent = t('rev_title');
  var pretty = false;
  body.innerHTML = '<pre class="code revcode" id="revC"></pre><p class="lbl">' + t('rev_try') + '</p><form class="trykey" id="tryF"><input id="tryIn" spellcheck="false" autocomplete="off" placeholder="XXXX-XXXX…"><button class="ghost sm" type="submit">' + t('rev_go') + '</button></form><p class="tres" id="tryRes"></p><p class="tipbox">' + t('rev_tip') + '</p>';
  function show() { $('#revC').innerHTML = '<span class="cm">/* LicenseCheck v2.3 - app.bundle.min.js */</span>\n' + hl(pretty ? REV_PRETTY : REV_MIN); pb.textContent = pretty ? t('rev_min') : t('rev_pretty'); }
  var pb = btn('', function () { pretty = !pretty; show(); });
  tools.appendChild(pb);
  show();
  $('#tryF').onsubmit = function (e) {
    e.preventDefault();
    var ok = window._0x4c1c($('#tryIn').value);
    var r = $('#tryRes'); r.className = 'tres ' + (ok ? 'ok' : 'bad'); r.textContent = ok ? t('rev_ok') : t('rev_bad');
    if (ok) $('#flagIn').value = $('#tryIn').value;
  };
}

/* ---------------- atelier de décodage ---------------- */
var atState = { recipe: [], view: 'txt', touched: false };
var OPS = ['b64d', 'b64e', 'hexd', 'hexe', 'xor', 'brute', 'rot', 'rev', 'url'];
function setAtelier(input, recipe) { $('#atIn').value = input; atState.recipe = recipe.slice(); renderAtelier(); }
function renderAtelier() {
  $('#atOps').innerHTML = OPS.map(function (o) { return '<button type="button" data-o="' + o + '">' + t('op_' + o) + '</button>'; }).join('');
  $$('#atOps button').forEach(function (b) {
    b.onclick = function () { var o = X.ops[b.dataset.o]; atState.touched = true; atState.recipe.push({ op: b.dataset.o, arg: o.def }); renderAtelier(); };
  });
  var R = $('#atRecipe');
  if (!atState.recipe.length) R.innerHTML = '<p class="empty">' + t('at_empty') + '</p>';
  else R.innerHTML = atState.recipe.map(function (s, i) {
    var o = X.ops[s.op];
    return '<div class="step"><b>' + (i + 1) + '. ' + t('op_' + s.op) + '</b>' + (o.arg ? '<span>' + t(o.arg) + '</span><input data-i2="' + i + '" value="' + esc(s.arg) + '" spellcheck="false">' : '') + '<button type="button" data-x="' + i + '" aria-label="remove">×</button></div>';
  }).join('');
  $$('#atRecipe input').forEach(function (inp) { inp.oninput = function () { atState.recipe[+inp.dataset.i2].arg = inp.value; runAtelier(); }; });
  $$('#atRecipe [data-x]').forEach(function (b) { b.onclick = function () { atState.recipe.splice(+b.dataset.x, 1); renderAtelier(); }; });
  runAtelier();
}
var lastOut = new Uint8Array(0);
function runAtelier() {
  var res = X.runRecipe(X.utf8($('#atIn').value), atState.recipe), out = $('#atOut');
  if (res.brute) {
    lastOut = res.data;
    out.innerHTML = '<span class="np">' + t('brute_note') + '</span>\n<div class="brute">' + res.brute.map(function (b) {
      return '<div data-k="' + b.k + '"><b>' + ('0' + b.k.toString(16)).slice(-2) + '</b><span>' + X.renderText(b.out.subarray(0, 140)) + '</span></div>';
    }).join('') + '</div>';
    $$('.brute div', out).forEach(function (d) {
      d.onclick = function () { atState.recipe[res.at] = { op: 'xor', arg: ('0' + (+d.dataset.k).toString(16)).slice(-2) }; renderAtelier(); };
    });
    return;
  }
  lastOut = res.data;
  var body = atState.view === 'hex' ? X.toHex(res.data, ' ') : X.renderText(res.data);
  out.innerHTML = (res.err ? '<span style="color:var(--bad)">⚠ ' + t(res.err === 'b64' ? 'err_b64' : 'err_hex') + ' (' + (res.at + 1) + ')</span>\n' : '') + body;
}
$('#atIn').addEventListener('input', function () { atState.touched = true; runAtelier(); });
$$('[data-view]').forEach(function (b) { b.onclick = function () { atState.view = b.dataset.view; $$('[data-view]').forEach(function (x) { x.classList.toggle('on', x === b); }); runAtelier(); }; });
$('#atCopy').onclick = function () { copy(X.latin(lastOut)); };

/* ---------------- classement ---------------- */
var REFS = [
  { pseudo: 'bot_root', n: 5, sv: ['web', 'crypto', 'stego', 'forensics', 'reverse'], hints: 0, time: 2470, score: 1000 },
  { pseudo: 'bot_b3_cyber', n: 4, sv: ['web', 'crypto', 'stego', 'forensics'], hints: 2, time: 3920, score: 620 },
  { pseudo: 'bot_curieux', n: 2, sv: ['web', 'crypto'], hints: 3, time: 2900, score: 175 }
];
function renderBoardLb() {
  var r = run();
  var rows = S.runs.map(function (x) { return { pseudo: x.pseudo, n: solvedCount(x), sv: Object.keys(x.solved), hints: hintsOf(x), time: elapsed(x), score: scoreOf(x), me: x.id === S.cur, live: !x.end }; })
    .concat(REFS.map(function (x) { return Object.assign({ ref: true }, x); }));
  rows.sort(function (a, b) { return b.score - a.score || a.time - b.time; });
  $('#lbBody').innerHTML = rows.map(function (x, i) {
    var fl = CH.map(function (c) { return '<i class="' + (x.sv.indexOf(c.id) >= 0 ? 'on' : '') + '" style="--c:' + COLORS[c.id] + '" title="' + chT(c.id).cat + '"></i>'; }).join('');
    return '<tr class="' + (x.me ? 'me' : '') + (x.ref ? ' ref' : '') + '"><td class="rk">' + (i + 1) + '</td><td>' + esc(x.pseudo) +
      '<small>' + (x.ref ? t('lb_ref') : t('ranks')[rankIdx(x.score, x.n)] + (x.live && x.n < 5 ? ' · ' + t('lb_inprog') : '')) + '</small></td><td><span class="fl">' + fl + '</span></td><td class="num">' + x.hints + '</td><td class="num">' + fmtTime(x.time) + '</td><td class="num"><b>' + nf(x.score) + '</b></td></tr>';
  }).join('');
}
$('#newRun').onclick = function () { S.cur = null; save(); renderAll(); $('#home').scrollIntoView({ behavior: 'smooth' }); $('#pseudo').value = ''; setTimeout(function () { $('#pseudo').focus(); }, 400); };
$('#wipe').onclick = function () { if (!confirm(t('wipe_confirm'))) return; S = { runs: [], cur: null }; save(); renderAll(); };

/* ---------------- certificat ---------------- */
var MONO = 'ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", Menlo, Consolas, monospace';
var SANS = 'system-ui, -apple-system, "Segoe UI", Roboto, Ubuntu, sans-serif';
function rr(x, a, b, w, h, r) { x.beginPath(); x.moveTo(a + r, b); x.arcTo(a + w, b, a + w, b + h, r); x.arcTo(a + w, b + h, a, b + h, r); x.arcTo(a, b + h, a, b, r); x.arcTo(a, b, a + w, b, r); x.closePath(); }
function fit(x, txt, font, size, maxW) { var s = size; do { x.font = font.replace('{s}', s); if (x.measureText(txt).width <= maxW) break; s -= 2; } while (s > 20); return s; }
function drawCert() {
  var r = run(), cv = $('#cert'), x = cv.getContext('2d'), W = 1080, H = 1350;
  var n = solvedCount(r), score = scoreOf(r), done = n === 5, rk = t('ranks')[rankIdx(score, n)];
  x.fillStyle = '#0b0a12'; x.fillRect(0, 0, W, H);
  var g = x.createRadialGradient(W * .85, 0, 0, W * .85, 0, 900); g.addColorStop(0, 'rgba(169,139,255,.30)'); g.addColorStop(1, 'rgba(169,139,255,0)'); x.fillStyle = g; x.fillRect(0, 0, W, H);
  g = x.createRadialGradient(0, H, 0, 0, H, 800); g.addColorStop(0, 'rgba(255,207,63,.16)'); g.addColorStop(1, 'rgba(255,207,63,0)'); x.fillStyle = g; x.fillRect(0, 0, W, H);
  x.strokeStyle = 'rgba(169,139,255,.07)'; x.lineWidth = 1;
  for (var i = 0; i <= W; i += 45) { x.beginPath(); x.moveTo(i + .5, 0); x.lineTo(i + .5, H); x.stroke(); }
  for (i = 0; i <= H; i += 45) { x.beginPath(); x.moveTo(0, i + .5); x.lineTo(W, i + .5); x.stroke(); }
  // cadre
  x.strokeStyle = done ? 'rgba(255,207,63,.75)' : 'rgba(169,139,255,.45)'; x.lineWidth = 3; rr(x, 34, 34, W - 68, H - 68, 28); x.stroke();
  x.strokeStyle = 'rgba(255,255,255,.06)'; x.lineWidth = 1; rr(x, 48, 48, W - 96, H - 96, 20); x.stroke();
  // grand drapeau en filigrane
  x.save(); x.globalAlpha = .07; x.fillStyle = '#ffcf3f'; x.translate(720, 150);
  x.fillRect(0, 0, 18, 360); x.beginPath(); x.moveTo(18, 10); x.lineTo(300, 10); x.lineTo(240, 100); x.lineTo(300, 190); x.lineTo(18, 190); x.closePath(); x.fill(); x.restore();
  // logo
  x.fillStyle = '#ffcf3f'; rr(x, 90, 96, 64, 64, 14); x.fill();
  x.fillStyle = '#0b0a12'; x.fillRect(110, 108, 6, 42); x.beginPath(); x.moveTo(116, 110); x.lineTo(140, 110); x.lineTo(134, 119); x.lineTo(140, 128); x.lineTo(116, 128); x.closePath(); x.fill();
  x.textBaseline = 'middle'; x.fillStyle = '#f6f3ff'; x.font = '700 30px ' + MONO; x.fillText((CFG.shop && CFG.shop.brand) || '0xSheets', 174, 116);
  x.fillStyle = '#a19cb9'; x.font = '24px ' + MONO; x.fillText('mini CTF', 174, 146);
  // titre
  x.textBaseline = 'alphabetic';
  x.fillStyle = done ? '#ffcf3f' : '#a98bff'; x.font = '700 30px ' + MONO;
  var ttl = done ? t('c_cert') : t('c_prog'); x.save(); if (x.letterSpacing !== undefined) x.letterSpacing = '6px'; x.fillText(ttl, 90, 262); x.restore();
  x.fillStyle = '#a19cb9'; x.font = '30px ' + SANS; x.fillText(t('c_awarded'), 90, 318);
  var ps = fit(x, r.pseudo, '800 {s}px ' + MONO, 104, W - 180);
  x.fillStyle = '#ffffff'; x.font = '800 ' + ps + 'px ' + MONO; x.fillText(r.pseudo, 90, 318 + ps);
  var y = 318 + ps + 74;
  // rang
  x.font = '700 30px ' + MONO; var rw = x.measureText(rk).width + 48;
  x.fillStyle = done ? 'rgba(255,207,63,.14)' : 'rgba(169,139,255,.14)'; rr(x, 90, y - 40, rw, 58, 29); x.fill();
  x.strokeStyle = done ? '#ffcf3f' : '#a98bff'; x.lineWidth = 2; x.stroke();
  x.fillStyle = done ? '#ffcf3f' : '#c9b8ff'; x.fillText(rk, 114, y);
  // score
  y += 172;
  x.fillStyle = '#ffcf3f'; x.font = '800 150px ' + MONO; var sTxt = String(score); x.fillText(sTxt, 84, y);
  var sw = x.measureText(sTxt).width;
  x.fillStyle = '#a19cb9'; x.font = '600 40px ' + MONO; x.fillText('/ 1000 pts', 84 + sw + 20, y);
  x.fillStyle = '#f6f3ff'; x.font = '700 40px ' + MONO; x.textAlign = 'right'; x.fillText(n + '/5 ' + t('c_flags'), W - 90, y); x.textAlign = 'left';
  // épreuves
  y += 42;
  CH.forEach(function (c, i) {
    var sv = r.solved[c.id], yy = y + i * 88, col = COLORS[c.id];
    x.fillStyle = sv ? 'rgba(255,255,255,.045)' : 'rgba(255,255,255,.02)'; rr(x, 90, yy, W - 180, 74, 16); x.fill();
    x.fillStyle = col; x.globalAlpha = sv ? 1 : .35; rr(x, 90, yy, 10, 74, 5); x.fill(); x.globalAlpha = 1;
    x.textBaseline = 'middle';
    x.fillStyle = sv ? col : '#6c6788'; x.font = '700 24px ' + MONO; x.fillText(chT(c.id).cat.toUpperCase(), 124, yy + 37);
    x.fillStyle = sv ? '#f6f3ff' : '#6c6788'; x.font = '28px ' + SANS; x.fillText(chT(c.id).title, 330, yy + 37);
    x.textAlign = 'right'; x.font = '700 28px ' + MONO;
    if (sv) { x.fillStyle = '#5cf2a0'; x.fillText('✓ ' + sv.pts, W - 120, yy + 37); }
    else { x.fillStyle = '#4a4560'; x.fillText('— / ' + c.pts, W - 120, yy + 37); }
    x.textAlign = 'left'; x.textBaseline = 'alphabetic';
  });
  // pied
  y += 5 * 88 + 48;
  var d = new Date(r.end || Date.now()).toLocaleDateString(lang === 'fr' ? 'fr-FR' : 'en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
  var hn = hintsOf(r);
  x.font = '26px ' + MONO; x.fillStyle = '#a19cb9';
  x.fillText(t('c_time') + ' ' + fmtTime(elapsed(r)) + '   ·   ' + t('c_hints') + ' ' + (hn || t('c_none')) + '   ·   ' + t('c_date', { d: d }), 90, y);
  x.fillStyle = '#6c6788'; x.font = '22px ' + MONO;
  x.fillText(t('c_id') + ' #' + r.id, 90, H - 82);
  x.textAlign = 'right'; x.fillStyle = '#ffcf3f'; x.font = '600 24px ' + MONO;
  x.fillText((CFG.siteUrl || '').replace(/^https?:\/\//, '').replace(/\/$/, ''), W - 90, H - 82); x.textAlign = 'left';
  return cv;
}
var certUrl = null;
function renderCert() {
  var r = run(), done = r && solvedCount(r) === 5;
  $('#certH').textContent = done ? t('cert_h_done') : t('cert_h');
  $('#certP').textContent = r ? (done ? t('cert_p_done') : t('cert_p')) : t('cert_none');
  $('#certImg').parentNode.hidden = !r;
  $$('#score .certc .btns').forEach(function (b) { b.hidden = !r; });
  if (!r) return;
  var cv = drawCert();
  cv.toBlob(function (b) {
    if (!b) return;
    if (certUrl) URL.revokeObjectURL(certUrl);
    certUrl = URL.createObjectURL(b);
    $('#certImg').src = certUrl; $('#certImg').alt = t('cert_h');
    $('#dl').href = certUrl;
    $('#dl').download = 'mini-ctf-' + r.pseudo.replace(/[^\w-]+/g, '_') + '.png';
  }, 'image/png');
}
function shareText() { var r = run(), n = solvedCount(r), s = scoreOf(r); return t('share_txt', { n: n, s: s, r: t('ranks')[rankIdx(s, n)] }) + ' ' + (CFG.siteUrl || location.href); }
$('#copyBtn').onclick = function () { if (run()) copy(shareText()); };
$('#shareBtn').onclick = function () {
  if (!run()) return;
  var txt = shareText();
  $('#cert').toBlob(function (b) {
    var file = b && new File([b], 'mini-ctf.png', { type: 'image/png' });
    if (navigator.canShare && file && navigator.canShare({ files: [file] })) navigator.share({ files: [file], text: txt }).catch(function () {});
    else if (navigator.share) navigator.share({ text: txt, url: CFG.siteUrl }).catch(function () {});
    else copy(txt);
  });
};

/* ---------------- effets ---------------- */
function toast(m, ok) {
  var d = document.createElement('div'); d.className = 'toast' + (ok ? ' ok' : ''); d.textContent = m;
  $('#toasts').appendChild(d); setTimeout(function () { d.remove(); }, 3600);
}
function copy(txt) {
  (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(function () { toast(t('copied')); }, function () {
    var ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast(t('copied')); } catch (e) {} ta.remove();
  });
}
var fxParts = [], fxRun = false;
function burst(col) {
  if (window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  var cv = $('#fx'), dpr = Math.min(2, window.devicePixelRatio || 1);
  cv.width = innerWidth * dpr; cv.height = innerHeight * dpr;
  var cols = [col, '#ffcf3f', '#ffffff', '#a98bff'];
  for (var i = 0; i < 140; i++) {
    var a = Math.random() * Math.PI * 2, v = 4 + Math.random() * 9;
    fxParts.push({ x: innerWidth / 2, y: innerHeight * .42, vx: Math.cos(a) * v, vy: Math.sin(a) * v - 4, s: 3 + Math.random() * 5, c: cols[i % 4], r: Math.random() * 6, life: 70 + Math.random() * 40 });
  }
  if (fxRun) return; fxRun = true;
  (function tick() {
    var x = cv.getContext('2d'); x.setTransform(dpr, 0, 0, dpr, 0, 0); x.clearRect(0, 0, innerWidth, innerHeight);
    fxParts = fxParts.filter(function (p) { return --p.life > 0; });
    fxParts.forEach(function (p) {
      p.vy += .25; p.vx *= .985; p.x += p.vx; p.y += p.vy; p.r += .2;
      x.save(); x.globalAlpha = Math.min(1, p.life / 30); x.translate(p.x, p.y); x.rotate(p.r); x.fillStyle = p.c; x.fillRect(-p.s / 2, -p.s / 2, p.s, p.s * .6); x.restore();
    });
    if (fxParts.length) requestAnimationFrame(tick); else { fxRun = false; x.clearRect(0, 0, innerWidth, innerHeight); }
  })();
}

/* ---------------- liens & démarrage ---------------- */
function renderLinks() {
  var sh = CFG.shop || {};
  $('#freeA').href = sh.freeUrl || '#'; $('#shopA').href = sh.packUrl || '#';
  $('#price').textContent = sh.price || '';
  $('#srcA').href = CFG.sourceUrl || '#'; $('#authA').href = CFG.authorUrl || '#';
}
function renderAll() {
  applyLang(); renderHome(); renderBoard(); renderHud(); renderBoardLb(); renderCert(); renderLinks();
  if (curC) { renderChal(false); }
}
$('#startF').addEventListener('submit', function (e) { e.preventDefault(); startRun($('#pseudo').value); });
$('#backBtn').onclick = closeChal;
$('#homeA').onclick = function (e) { e.preventDefault(); if (curC) closeChal(); window.scrollTo({ top: 0, behavior: 'smooth' }); };
$('#langBtn').onclick = function () {
  lang = lang === 'fr' ? 'en' : 'fr'; store(LS_LANG, lang);
  renderAll(); typeTerm(); renderAtelier();
  if (curC) { renderChal(true); try { history.replaceState(null, '', '#' + (lang === 'en' ? 'en-' : '') + curC.id); } catch (e) {} }
  else try { history.replaceState(null, '', lang === 'en' ? '#en' : location.pathname + location.search); } catch (e) {}
};
document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && curC && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') closeChal(); });

renderAll(); renderAtelier(); typeTerm();
var r0 = run(); if (r0) $('#pseudo').value = r0.pseudo;
var m = location.hash.match(/^#(?:en-)?(web|crypto|stego|forensics|reverse)$/);
if (m && run()) openChal(m[1]);
})();
