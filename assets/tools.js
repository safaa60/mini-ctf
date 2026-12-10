/* Outils : SHA-256, atelier de décodage, lecture PCAP, lecture PNG. Aucune dépendance. */
(function () {
'use strict';
var X = window.CTFX = {};

/* ---------- SHA-256 (secours si crypto.subtle n'existe pas, ex. fichier local) ---------- */
function sha256js(bytes) {
  var K = [], H = [], i, j;
  function frac(x) { return ((x - Math.floor(x)) * 4294967296) >>> 0; }
  var n = 2, c = 0;
  while (c < 64) { var p = true; for (j = 2; j * j <= n; j++) if (n % j === 0) { p = false; break; } if (p) { if (c < 8) H[c] = frac(Math.pow(n, 1 / 2)); K[c] = frac(Math.pow(n, 1 / 3)); c++; } n++; }
  var l = bytes.length, bl = ((l + 9 + 63) >> 6) << 6, m = new Uint8Array(bl);
  m.set(bytes); m[l] = 0x80;
  var dv = new DataView(m.buffer); dv.setUint32(bl - 4, (l * 8) >>> 0); dv.setUint32(bl - 8, Math.floor(l / 536870912));
  var w = new Uint32Array(64);
  for (var o = 0; o < bl; o += 64) {
    for (i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (i = 16; i < 64; i++) {
      var a = w[i - 15], b = w[i - 2];
      var s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      var s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    var A = H[0], B = H[1], C = H[2], D = H[3], E = H[4], F = H[5], G = H[6], HH = H[7];
    for (i = 0; i < 64; i++) {
      var S1 = ((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7));
      var ch = (E & F) ^ (~E & G);
      var t1 = (HH + S1 + ch + K[i] + w[i]) | 0;
      var S0 = ((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10));
      var mj = (A & B) ^ (A & C) ^ (B & C);
      var t2 = (S0 + mj) | 0;
      HH = G; G = F; F = E; E = (D + t1) | 0; D = C; C = B; B = A; A = (t1 + t2) | 0;
    }
    H[0] = (H[0] + A) | 0; H[1] = (H[1] + B) | 0; H[2] = (H[2] + C) | 0; H[3] = (H[3] + D) | 0;
    H[4] = (H[4] + E) | 0; H[5] = (H[5] + F) | 0; H[6] = (H[6] + G) | 0; H[7] = (H[7] + HH) | 0;
  }
  return H.map(function (h) { return ('0000000' + (h >>> 0).toString(16)).slice(-8); }).join('');
}
X.sha256 = function (str) {
  var bytes = new TextEncoder().encode(str);
  if (window.crypto && crypto.subtle && window.isSecureContext) {
    return crypto.subtle.digest('SHA-256', bytes).then(function (buf) {
      return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
    }).catch(function () { return sha256js(bytes); });
  }
  return Promise.resolve(sha256js(bytes));
};

/* ---------- octets <-> texte ---------- */
var enc = new TextEncoder();
X.utf8 = function (s) { return enc.encode(s); };
X.latin = function (u8) { var s = ''; for (var i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return s; };
X.toHex = function (u8, sep) { var a = []; for (var i = 0; i < u8.length; i++) a.push(('0' + u8[i].toString(16)).slice(-2)); return a.join(sep || ''); };
X.printableRatio = function (u8) {
  if (!u8.length) return 0;
  var ok = 0;
  for (var i = 0; i < u8.length; i++) { var b = u8[i]; if ((b >= 32 && b < 127) || b === 10 || b === 13 || b === 9) ok++; }
  return ok / u8.length;
};
/* rendu HTML : texte lisible, octets non imprimables en « · » */
X.renderText = function (u8) {
  try {
    var s = new TextDecoder('utf-8', { fatal: true }).decode(u8);
    if (!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(s)) return esc(s);
  } catch (e) {}
  var out = '', run = '';
  for (var i = 0; i < u8.length; i++) {
    var b = u8[i];
    if ((b >= 32 && b < 127) || b === 10 || b === 9) { if (run) { out += '<span class="np">' + run + '</span>'; run = ''; } out += esc(String.fromCharCode(b)); }
    else run += '·';
  }
  if (run) out += '<span class="np">' + run + '</span>';
  return out;
};
function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
X.esc = esc;

/* ---------- opérations de l'atelier ---------- */
function b64d(u8) {
  var s = X.latin(u8).split(/\r?\n/).filter(function (l) { return !/^-----/.test(l); }).join('').replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  var bin = atob(s), out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64e(u8) { return X.utf8(btoa(X.latin(u8))); }
function hexd(u8) {
  var s = X.latin(u8).replace(/0x/gi, '').replace(/[\s:,\-.]+/g, '');
  if (!/^[0-9a-f]*$/i.test(s) || s.length % 2) throw new Error('hex');
  var out = new Uint8Array(s.length / 2);
  for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
function rot(u8, n) {
  n = ((parseInt(n, 10) || 0) % 26 + 26) % 26;
  var out = new Uint8Array(u8.length);
  for (var i = 0; i < u8.length; i++) {
    var b = u8[i];
    if (b >= 65 && b <= 90) b = 65 + (b - 65 + n) % 26;
    else if (b >= 97 && b <= 122) b = 97 + (b - 97 + n) % 26;
    out[i] = b;
  }
  return out;
}
function xorOp(u8, keyHex) {
  var k = (keyHex || '').replace(/0x/gi, '').replace(/[^0-9a-f]/gi, '');
  if (k.length % 2) k = '0' + k;
  if (!k.length) return u8;
  var kb = hexd(X.utf8(k)), out = new Uint8Array(u8.length);
  for (var i = 0; i < u8.length; i++) out[i] = u8[i] ^ kb[i % kb.length];
  return out;
}
X.ops = {
  b64d: { fn: function (d) { try { return b64d(d); } catch (e) { throw new Error('b64'); } } },
  b64e: { fn: b64e },
  hexd: { fn: hexd },
  hexe: { fn: function (d) { return X.utf8(X.toHex(d)); } },
  rot: { arg: 'n', def: '13', fn: rot },
  xor: { arg: 'key', def: '00', fn: xorOp },
  brute: { terminal: true },
  rev: { fn: function (d) { return d.slice().reverse(); } },
  url: { fn: function (d) { try { return X.utf8(decodeURIComponent(X.latin(d).replace(/\+/g, ' '))); } catch (e) { return d; } } }
};
X.bruteXor = function (u8) {
  var res = [];
  for (var k = 0; k < 256; k++) {
    var o = new Uint8Array(u8.length), score = 0;
    for (var i = 0; i < u8.length; i++) {
      var b = o[i] = u8[i] ^ k;
      if (b === 32) score += 2; else if ((b >= 65 && b <= 90) || (b >= 97 && b <= 122)) score += 1.5; else if (b >= 33 && b < 127) score += 1; else score -= 4;
    }
    res.push({ k: k, out: o, score: score / Math.max(1, u8.length) });
  }
  res.sort(function (a, b) { return b.score - a.score; });
  return res.slice(0, 8);
};
/* recipe = [{op, arg}] ; renvoie {data, brute?, err?} */
X.runRecipe = function (input, recipe) {
  var d = input;
  for (var i = 0; i < recipe.length; i++) {
    var st = recipe[i], op = X.ops[st.op];
    if (op.terminal) return { data: d, brute: X.bruteXor(d), at: i };
    try { d = op.fn(d, st.arg); } catch (e) { return { data: d, err: e.message, at: i }; }
  }
  return { data: d };
};

/* ---------- PCAP ---------- */
function ipStr(b, o) { return b[o] + '.' + b[o + 1] + '.' + b[o + 2] + '.' + b[o + 3]; }
function readName(b, o, base) {
  var labels = [], jumped = false, end = o, guard = 0;
  while (guard++ < 64) {
    var l = b[o];
    if (l === undefined) break;
    if ((l & 0xc0) === 0xc0) { if (!jumped) end = o + 2; o = base + (((l & 0x3f) << 8) | b[o + 1]); jumped = true; continue; }
    if (l === 0) { if (!jumped) end = o + 1; break; }
    labels.push(X.latin(b.subarray(o + 1, o + 1 + l)));
    o += l + 1;
  }
  return { name: labels.join('.'), end: end };
}
var QT = { 1: 'A', 2: 'NS', 5: 'CNAME', 15: 'MX', 16: 'TXT', 28: 'AAAA', 12: 'PTR' };
var RC = { 0: 'No error', 2: 'Server failure', 3: 'No such name', 5: 'Refused' };
function parseDNS(b, o) {
  var id = (b[o] << 8) | b[o + 1], fl = (b[o + 2] << 8) | b[o + 3], qd = (b[o + 4] << 8) | b[o + 5], an = (b[o + 6] << 8) | b[o + 7];
  var p = o + 12, qs = [], ans = [];
  for (var i = 0; i < qd; i++) { var r = readName(b, p, o); p = r.end; qs.push({ name: r.name, type: (b[p] << 8) | b[p + 1] }); p += 4; }
  for (i = 0; i < an; i++) {
    r = readName(b, p, o); p = r.end;
    var t = (b[p] << 8) | b[p + 1], len = (b[p + 8] << 8) | b[p + 9]; p += 10;
    ans.push({ name: r.name, type: t, data: t === 1 ? ipStr(b, p) : X.toHex(b.subarray(p, p + len)) });
    p += len;
  }
  return { id: id, resp: !!(fl & 0x8000), rcode: fl & 15, qs: qs, ans: ans };
}
X.parsePcap = function (buf) {
  var dv = new DataView(buf), b = new Uint8Array(buf), le;
  var magic = dv.getUint32(0, true);
  if (magic === 0xa1b2c3d4) le = true; else if (magic === 0xd4c3b2a1) le = false; else throw new Error('pcap');
  var off = 24, pk = [], t0 = null, n = 0;
  while (off + 16 <= b.length) {
    var ts = dv.getUint32(off, le) + dv.getUint32(off + 4, le) / 1e6, cl = dv.getUint32(off + 8, le);
    var fr = b.subarray(off + 16, off + 16 + cl);
    off += 16 + cl;
    if (t0 === null) t0 = ts;
    var P = { no: ++n, t: ts - t0, ts: ts, len: cl, raw: fr, proto: 'ETH', info: '', src: '', dst: '', layers: [] };
    P.layers.push('Ethernet II, Src: ' + X.toHex(fr.subarray(6, 12), ':') + ', Dst: ' + X.toHex(fr.subarray(0, 6), ':'));
    if (((fr[12] << 8) | fr[13]) === 0x0800) {
      var io = 14, ihl = (fr[io] & 15) * 4, proto = fr[io + 9];
      P.src = ipStr(fr, io + 12); P.dst = ipStr(fr, io + 16); P.proto = 'IPv4';
      P.layers.push('Internet Protocol Version 4, Src: ' + P.src + ', Dst: ' + P.dst + ', TTL: ' + fr[io + 8]);
      var to = io + ihl;
      if (proto === 17) {
        P.sport = (fr[to] << 8) | fr[to + 1]; P.dport = (fr[to + 2] << 8) | fr[to + 3];
        P.proto = 'UDP'; P.info = P.sport + ' → ' + P.dport;
        P.layers.push('User Datagram Protocol, Src Port: ' + P.sport + ', Dst Port: ' + P.dport);
        if (P.sport === 53 || P.dport === 53) {
          try {
            var d = parseDNS(fr, to + 8); P.dns = d; P.proto = 'DNS';
            var q = d.qs[0] || { name: '', type: 1 };
            P.qname = q.name;
            P.info = 'Standard query ' + (d.resp ? 'response ' : '') + '0x' + ('000' + d.id.toString(16)).slice(-4) + ' ' + (QT[q.type] || q.type) + ' ' + q.name;
            if (d.resp) {
              if (d.rcode) P.info += ' ' + RC[d.rcode];
              d.ans.forEach(function (a) { P.info += ' ' + (QT[a.type] || a.type) + ' ' + a.data; });
            }
            var L = 'Domain Name System (' + (d.resp ? 'response' : 'query') + ')\n    Transaction ID: 0x' + d.id.toString(16) + '\n    Queries:\n' + d.qs.map(function (x) { return '        ' + x.name + ': type ' + (QT[x.type] || x.type) + ', class IN'; }).join('\n');
            if (d.resp) L += '\n    Reply code: ' + (RC[d.rcode] || d.rcode) + (d.ans.length ? '\n    Answers:\n' + d.ans.map(function (x) { return '        ' + x.name + ': type ' + (QT[x.type] || x.type) + ', addr ' + x.data; }).join('\n') : '');
            P.layers.push(L);
          } catch (e) {}
        }
      } else if (proto === 6) {
        P.sport = (fr[to] << 8) | fr[to + 1]; P.dport = (fr[to + 2] << 8) | fr[to + 3];
        var seq = dv.getUint32(0) * 0 + ((fr[to + 4] << 24) | (fr[to + 5] << 16) | (fr[to + 6] << 8) | fr[to + 7]) >>> 0;
        var doff = (fr[to + 12] >> 4) * 4, f = fr[to + 13], pay = fr.subarray(to + doff);
        var fl = []; if (f & 2) fl.push('SYN'); if (f & 16) fl.push('ACK'); if (f & 8) fl.push('PSH'); if (f & 1) fl.push('FIN'); if (f & 4) fl.push('RST');
        P.proto = 'TCP'; P.payload = pay;
        P.info = P.sport + ' → ' + P.dport + ' [' + fl.join(', ') + '] Len=' + pay.length;
        P.layers.push('Transmission Control Protocol, Src Port: ' + P.sport + ', Dst Port: ' + P.dport + ', Seq: ' + seq + ', Flags: [' + fl.join(', ') + '], Len: ' + pay.length);
        if (pay.length) {
          var head = X.latin(pay.subarray(0, 8));
          if (/^(GET|POST|PUT|HEAD|HTTP\/)/.test(head)) {
            P.proto = 'HTTP';
            var txt = X.latin(pay), first = txt.split('\r\n')[0];
            P.info = first;
            P.layers.push('Hypertext Transfer Protocol\n' + txt.replace(/\r\n/g, '\n').split('\n').map(function (l) { return '    ' + l; }).join('\n'));
          } else if (pay[0] === 0x17 && pay[1] === 3) {
            P.proto = 'TLSv1.3'; P.info = 'Application Data';
            P.layers.push('Transport Layer Security\n    TLSv1.3 Record Layer: Application Data (chiffré)');
          }
        }
      }
    }
    pk.push(P);
  }
  return pk;
};
X.hexdump = function (u8) {
  var out = [];
  for (var o = 0; o < u8.length; o += 16) {
    var row = u8.subarray(o, o + 16), hx = [], as = '';
    for (var i = 0; i < 16; i++) {
      hx.push(i < row.length ? ('0' + row[i].toString(16)).slice(-2) : '  ');
      if (i < row.length) as += row[i] >= 32 && row[i] < 127 ? String.fromCharCode(row[i]) : '.';
    }
    out.push(('000' + o.toString(16)).slice(-4) + '  ' + hx.slice(0, 8).join(' ') + '  ' + hx.slice(8).join(' ') + '  ' + as);
  }
  return out.join('\n');
};
/* filtre façon Wireshark (sous-ensemble) */
X.makeFilter = function (expr) {
  expr = (expr || '').trim();
  if (!expr) return function () { return true; };
  var parts = expr.split(/\s*(?:&&|\band\b)\s*/i).filter(Boolean);
  var tests = parts.map(function (p) {
    var neg = false;
    if (/^(!|not\s+)/i.test(p)) { neg = true; p = p.replace(/^(!|not\s+)\s*/i, ''); }
    var t, m;
    if ((m = p.match(/^([a-z.]+)\s*(==|!=|contains)\s*"?([^"]+?)"?$/i))) {
      var f = m[1].toLowerCase(), op = m[2].toLowerCase(), v = m[3].toLowerCase();
      var get = {
        'ip.addr': function (P) { return [P.src, P.dst]; }, 'ip.src': function (P) { return [P.src]; }, 'ip.dst': function (P) { return [P.dst]; },
        'tcp.port': function (P) { return P.proto !== 'UDP' && P.proto !== 'DNS' ? [String(P.sport), String(P.dport)] : []; },
        'udp.port': function (P) { return P.proto === 'UDP' || P.proto === 'DNS' ? [String(P.sport), String(P.dport)] : []; },
        'port': function (P) { return [String(P.sport), String(P.dport)]; },
        'dns.qry.name': function (P) { return P.qname ? [P.qname] : []; },
        'frame.number': function (P) { return [String(P.no)]; },
        'info': function (P) { return [P.info]; }
      }[f];
      if (!get) return null;
      t = function (P) {
        var vals = get(P).map(function (x) { return String(x).toLowerCase(); });
        if (op === 'contains') return vals.some(function (x) { return x.indexOf(v) >= 0; });
        if (op === '==') return vals.indexOf(v) >= 0;
        return vals.indexOf(v) < 0;
      };
    } else if (/^(dns|http|tcp|udp|tls|ip)$/i.test(p)) {
      var pr = p.toLowerCase();
      t = function (P) {
        var x = P.proto.toLowerCase();
        if (pr === 'tcp') return x === 'tcp' || x === 'http' || x.indexOf('tls') === 0;
        if (pr === 'udp') return x === 'udp' || x === 'dns';
        if (pr === 'tls') return x.indexOf('tls') === 0;
        if (pr === 'ip') return !!P.src;
        return x === pr;
      };
    } else {
      var s = p.toLowerCase();
      t = function (P) { return (P.info + ' ' + P.src + ' ' + P.dst + ' ' + P.proto).toLowerCase().indexOf(s) >= 0; };
    }
    return neg ? function (P) { return !t(P); } : t;
  });
  if (tests.some(function (t) { return !t; })) return null;
  return function (P) { return tests.every(function (t) { return t(P); }); };
};

/* ---------- PNG : blocs et métadonnées ---------- */
X.parsePng = function (buf) {
  var b = new Uint8Array(buf), dv = new DataView(buf), o = 8, chunks = [], text = [];
  while (o + 8 <= b.length) {
    var len = dv.getUint32(o), type = X.latin(b.subarray(o + 4, o + 8));
    var data = b.subarray(o + 8, o + 8 + len);
    chunks.push(type);
    if (type === 'tEXt') {
      var z = data.indexOf(0);
      text.push([X.latin(data.subarray(0, z)), new TextDecoder('latin1').decode(data.subarray(z + 1))]);
    } else if (type === 'IHDR') {
      text.unshift(['Dimensions', dv.getUint32(o + 8) + ' × ' + dv.getUint32(o + 12) + ' px, ' + data[8] + ' bits/canal']);
    }
    o += 12 + len;
    if (type === 'IEND') break;
  }
  var uniq = [];
  chunks.forEach(function (c) { var last = uniq[uniq.length - 1]; if (last && last[0] === c) last[1]++; else uniq.push([c, 1]); });
  return { chunks: uniq.map(function (c) { return c[1] > 1 ? c[0] + '×' + c[1] : c[0]; }), text: text, size: b.length };
};
})();
