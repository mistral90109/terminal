// Web Terminal for Render.com: one file, no npm packages. Linux shell, password protected.
// Required env var:  TERMINAL_PASSWORD  (min 8 chars; use a long random one)
// Optional env vars: PORT (Render sets it), CMD_TIMEOUT_SEC (default 300, 0 = no limit),
//                    ALLOWED_HOSTS (comma list, e.g. "term.example.com,web-terminal.onrender.com")
// WARNING: anyone with the password gets a shell on this server. Keep the password secret.
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto'), { spawn, spawnSync } = require('child_process');

const PORT = +process.env.PORT || 10000, HOST = '0.0.0.0';
const PASSWORD = process.env.TERMINAL_PASSWORD || '';
const TIMEOUT = process.env.CMD_TIMEOUT_SEC === undefined ? 300 : +process.env.CMD_TIMEOUT_SEC;
const ALLOWED_HOSTS = (process.env.ALLOWED_HOSTS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
// To embed the terminal in another site with an iframe, set FRAME_ANCESTORS to that site's origin(s),
// e.g. "https://csr.freedev.app". Empty (default) = framing is blocked.
const FRAME_ANCESTORS = (process.env.FRAME_ANCESTORS || '').split(/[\s,]+/).filter(o => /^https?:\/\/[a-z0-9.*:-]+$/i.test(o));
const SAMESITE = FRAME_ANCESTORS.length ? 'None' : 'Strict';   // None is needed for a cross-site iframe login
const SESSION_MS = 12 * 3600 * 1000;
const START_CWD = process.cwd();
const SHELL = fs.existsSync('/bin/bash') ? '/bin/bash' : true;

if (PASSWORD.length < 8) {
  console.error('Refusing to start: set the TERMINAL_PASSWORD environment variable (at least 8 characters).');
  process.exit(1);
}

// ---------- auth ----------
const sha = s => crypto.createHash('sha256').update(s).digest();
const passwordOk = p => crypto.timingSafeEqual(sha(String(p)), sha(PASSWORD));
const sessions = new Map();          // id -> { csrf, cwd, exp }
const fails = new Map();             // ip -> { n, until }
let globalFails = [], globalLock = 0;
setInterval(() => { const t = Date.now(); for (const [k, v] of sessions) if (v.exp < t) sessions.delete(k); }, 600000).unref();

const clientIp = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
const isHttps = req => req.headers['x-forwarded-proto'] === 'https';

function getSession(req) {
  const m = /(?:^|;\s*)wt_session=([a-f0-9]{48})/.exec(req.headers.cookie || '');
  const s = m && sessions.get(m[1]);
  if (!s) return null;
  if (s.exp < Date.now()) { sessions.delete(m[1]); return null; }
  s.id = m[1];
  return s;
}

function send(res, code, type, body, extra) {
  res.writeHead(code, Object.assign({
    'content-type': type,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...(FRAME_ANCESTORS.length ? {} : { 'x-frame-options': 'SAMEORIGIN' }),
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'self' " + FRAME_ANCESTORS.join(' ') + "; base-uri 'none'"
  }, extra || {}));
  res.end(body);
}

function readBody(req, limit, cb) {
  let body = '';
  req.on('data', c => { body += c; if (body.length > limit) req.destroy(); });
  req.on('end', () => cb(body));
}

// ---------- suggestions ----------
// [command, description, optional chip label]. Entries with a label also appear as quick buttons.
// Descriptions include Windows-style names, so typing "ipconfig", "ping", "nslookup" or "systeminfo"
// finds the Linux equivalent. At startup each entry is checked, and any entry that needs a program
// which is not installed on this server is dropped, so everything shown is expected to work.
const SUGGEST_ALL = [
  // --- network (works everywhere: node + curl) ---
  ['node -e "console.log(require(\'os\').networkInterfaces())"', 'ipconfig / ifconfig equivalent: network interfaces and IP addresses', 'Network interfaces'],
  ['curl https://ifconfig.me', 'Show this server public IP address', 'Public IP'],
  ['curl -I https://google.com', 'Check HTTP response headers', 'HTTP headers'],
  ['curl -o /dev/null -s -w "DNS %{time_namelookup}s  Connect %{time_connect}s  TLS %{time_appconnect}s  Total %{time_total}s  HTTP %{http_code}\\n" https://google.com', 'ping equivalent: connection and response time to a website', 'Ping (timing)'],
  ['node -e "require(\'dns\').lookup(\'google.com\',{all:true},(e,a)=>console.log(e||a))"', 'nslookup equivalent: resolve a domain name to IP addresses', 'DNS lookup'],
  ['node -e "require(\'dns\').resolveMx(\'gmail.com\',(e,a)=>console.log(e||a))"', 'nslookup -type=MX equivalent: mail servers of a domain'],
  ['node -e "const s=require(\'net\').connect(443,\'google.com\');s.setTimeout(5000);s.on(\'connect\',()=>{console.log(\'port open\');process.exit()});s.on(\'error\',e=>{console.log(e.message);process.exit(1)});s.on(\'timeout\',()=>{console.log(\'timeout\');process.exit(1)})"', 'telnet / Test-NetConnection equivalent: is a TCP port open?', 'Port check'],
  ['curl -vI https://example.com 2>&1 | grep -i "expire date"', 'Check when an HTTPS certificate expires', 'Cert expiry'],
  ['cat /proc/net/dev', 'Traffic per network interface (ifconfig / netstat -e equivalent)'],
  ['cat /etc/resolv.conf', 'DNS servers used by this machine'],
  ['cat /etc/hosts', 'Hosts file'],
  // --- curl ---
  ['curl -i https://example.com', 'Response headers plus body'],
  ['curl -v https://example.com', 'Verbose: TLS handshake, request and response'],
  ['curl -L http://google.com', 'Follow redirects'],
  ['curl -k https://example.com', 'Ignore TLS certificate errors'],
  ['curl  "https://mcq.website.com.bd/get-mcq-questions/105"', 'Ignore TLS certificate errors'],
  ['curl -m 10 https://example.com', 'Give up after 10 seconds'],
  ['curl -s https://httpbin.org/headers', 'Show the headers your request sends'],
  ['curl -s https://httpbin.org/ip', 'Show your public IP as JSON'],
  ['curl -A "Mozilla/5.0" https://httpbin.org/user-agent', 'Set a custom User-Agent'],
  ['curl -H "Accept: application/json" https://httpbin.org/get', 'Send a custom header'],
  ['curl -d "a=1&b=2" https://httpbin.org/post', 'POST form data'],
  ['curl --json \'{"a":1}\' https://httpbin.org/post', 'POST JSON data'],
  ['curl -X DELETE https://httpbin.org/delete', 'Send a DELETE request'],
  ['curl -u user:pass https://httpbin.org/basic-auth/user/pass', 'Test Basic authentication'],
  ['curl --version', 'curl version and supported features'],
  // --- system ---
  ['node -e "const o=require(\'os\');console.log(o.type(),o.release(),o.arch(),o.cpus().length+\' CPU\',Math.round(o.totalmem()/1048576)+\' MB RAM\',Math.round(o.uptime()/3600)+\' h up\')"', 'systeminfo equivalent: OS, CPU, RAM and uptime', 'System info'],
  ['cat /etc/os-release', 'Linux distribution and version (ver equivalent)', 'OS version'],
  ['cat /proc/meminfo | head -5', 'Memory usage (free equivalent)', 'Memory'],
  ['df -h', 'Disk usage', 'Disk space'],
  ['ls -la', 'List all files with details (dir equivalent)', 'List files'],
  ['whoami', 'Show current user', 'Who am I'],
  ['uname -a', 'Kernel and system information'],
  ['pwd', 'Show current directory'],
  ['id', 'Show user and group IDs'],
  ['hostname', 'Display server name'],
  ['date', 'Server date and time'],
  ['uptime', 'How long the server has been up'],
  ['cat /proc/loadavg', 'CPU load average'],
  ['nproc', 'Number of CPU cores'],
  ['du -sh *', 'Size of each item in this folder'],
  ['env | sort', 'Environment variables (tasklist / set equivalent)'],
  ['echo $PATH', 'Program search path'],
  ['which curl', 'Find where a program is installed (where equivalent)'],
  ['node -v', 'Node.js version'],
  ['npm -v', 'npm version'],
  ['git --version', 'Git version'],
  ['python3 --version', 'Python version'],
  // --- only shown if installed on this server ---
  ['free -m', 'Memory usage in MB'],
  ['ps aux', 'List running processes (tasklist equivalent)'],
  ['top -bn1 | head -20', 'Top processes snapshot'],
  ['ip addr', 'Network interfaces and IPs (ipconfig equivalent)'],
  ['ifconfig', 'Network interfaces and IPs (ipconfig equivalent)'],
  ['ss -tulpn', 'Listening ports (netstat equivalent)'],
  ['netstat -tulpn', 'Listening ports'],
  ['ping -c 4 8.8.8.8', 'Test connectivity (4 packets)'],
  ['ping -c 4 google.com', 'Ping a domain'],
  ['traceroute google.com', 'Trace network route (tracert equivalent)'],
  ['nslookup google.com', 'DNS lookup'],
  ['dig google.com', 'Full DNS query'],
  ['dig google.com +short', 'Short DNS answer'],
  ['host google.com', 'Simple DNS lookup'],
  ['wget -qO- https://example.com', 'Download a page to the screen'],
  ['tree -L 2', 'Directory tree, 2 levels (tree equivalent)'],
  ['cal', 'Show calendar'],
  // --- shortcuts ---
  ['clear', 'Clear terminal (cls equivalent)'],
  ['help', 'Bash built-in commands']
];

const haveCache = new Map();
function haveProgram(w) {
  if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) return true;
  if (!haveCache.has(w)) {
    const r = spawnSync(SHELL === true ? '/bin/sh' : SHELL, ['-c', 'command -v -- "$1" >/dev/null 2>&1', 'sh', w], { stdio: 'ignore', timeout: 3000 });
    haveCache.set(w, r.status === 0);
  }
  return haveCache.get(w);
}
function suggestionWorks(cmd) {
  const flat = cmd.replace(/"[^"]*"|'[^']*'/g, '""');   // ignore text inside quotes
  return flat.split(/\|\||&&|\||;/).every(seg => { const w = seg.trim().split(/\s+/)[0]; return !w || haveProgram(w); });
}
const SUGGEST = SUGGEST_ALL.filter(x => suggestionWorks(x[0]));
console.log('Suggestions available on this server: ' + SUGGEST.length + ' of ' + SUGGEST_ALL.length);

// ---------- pages ----------
const LOGIN = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Terminal - Login</title>
<style>
:root{--bg:#10151c;--bar:#18202b;--fg:#d7dee8;--dim:#7d8a9c;--prompt:#5cc8e8;--err:#ff7b72}
*{box-sizing:border-box}html,body{height:100%;margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-monospace,"Cascadia Code",Consolas,Menlo,monospace}
body{display:flex;align-items:center;justify-content:center;padding:16px}
form{width:100%;max-width:360px;background:var(--bar);border:1px solid #243041;padding:24px}
h1{margin:0 0 4px;font-size:18px;font-weight:600}p{margin:0 0 16px;color:var(--dim);font-size:13px}
input{width:100%;padding:10px;background:var(--bg);border:1px solid #243041;color:var(--fg);font:inherit}
button{width:100%;margin-top:12px;padding:10px;background:var(--prompt);color:#06222b;border:0;font:inherit;font-weight:600;cursor:pointer}
.e{margin-top:12px;color:var(--err);font-size:13px}
:focus-visible{outline:2px solid var(--prompt);outline-offset:2px}
</style></head><body>
<form method="post" action="/login">
<!-- Cyber Radiant Navigation Buttons -->
<style>
  .home-buttons {
    position: fixed;
    top: calc(env(safe-area-inset-top, 0px) + 12px);
    right: 14px;
    z-index: 99999;

    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .home-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    padding: 10px 16px;

    font: 800 14px/1 system-ui, sans-serif;
    text-decoration: none;
    white-space: nowrap;
    color: #000000;

    background: linear-gradient(
      120deg,
      #00f5ff,
      #00ff9d,
      #aaff00,
      #00d9ff
    );

    background-size: 300% 300%;
    border: 1px solid #00f5ff;
    border-radius: 999px;

    box-shadow:
      0 0 6px #00f5ff,
      0 0 14px rgba(0, 255, 200, .65),
      0 0 28px rgba(0, 200, 255, .4);

    animation: cyberGlow 4s ease infinite;
    transition: transform .25s ease, box-shadow .25s ease;
  }

  .home-btn:hover {
    transform: translateY(-2px) scale(1.04);

    box-shadow:
      0 0 10px #00f5ff,
      0 0 22px #00ff9d,
      0 0 40px rgba(0, 200, 255, .8);
  }

  .home-btn:focus-visible {
    outline: 3px solid #00f5ff;
    outline-offset: 4px;
  }

  @keyframes cyberGlow {
    0%   { background-position: 0% 50%; }
    50%  { background-position: 100% 50%; }
    100% { background-position: 0% 50%; }
  }

  body {
    padding-top: 68px !important;
  }

  @media (max-width: 480px) {
    .home-buttons {
      right: 8px;
      gap: 6px;
    }

    .home-btn {
      padding: 9px 11px;
      font-size: 12px;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .home-btn {
      animation: none;
      transition: none;
    }
  }
</style>

<div class="home-buttons">
  <a class="home-btn" href="https://csr.freedev.app/">
    ← CSR - Home Page
  </a>

  <a class="home-btn" href="https://csr.freedev.app/tools">
    ← Back to Tools
  </a>
</div>

<h1>Web Terminal</h1><p>Enter the password to continue.</p>
<input type="password" name="password" autocomplete="current-password" aria-label="Password" autofocus required>
<button type="submit">Log in</button>
__ERR__
</form></body></html>`;

const PAGE = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Terminal</title>
<style>
:root{--bg:#10151c;--bar:#18202b;--fg:#d7dee8;--dim:#7d8a9c;--prompt:#5cc8e8;--err:#ff7b72}
*{box-sizing:border-box}html,body{height:100%;margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-monospace,"Cascadia Code",Consolas,Menlo,monospace}
.bar{height:34px;display:flex;align-items:center;gap:12px;padding:0 14px;background:var(--bar);color:var(--dim);font-size:13px;border-bottom:1px solid #243041}
.bar span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar a{color:var(--prompt);cursor:pointer;text-decoration:underline;flex:none}
#term{height:calc(100% - 34px);overflow-y:auto;padding:12px 16px 40px;cursor:text}
.l{white-space:pre-wrap;word-break:break-word;min-height:1.5em}.dim{color:var(--dim)}.err{color:var(--err)}.pr{color:var(--prompt)}
.row{display:flex;gap:8px}.row .p{color:var(--prompt);white-space:pre;flex:none;max-width:60%;overflow:hidden;text-overflow:ellipsis}
#inp{flex:1;min-width:0;background:transparent;border:0;outline:0;color:var(--fg);font:inherit;caret-color:var(--prompt)}
:focus-visible{outline:2px solid var(--prompt);outline-offset:2px}
#sug{margin:4px 0 0;border:1px solid #243041;background:var(--bar);max-width:680px}
.s{display:flex;gap:18px;padding:4px 10px;cursor:pointer;align-items:baseline}
.s b{color:var(--prompt);font-weight:400;flex:0 1 auto;max-width:65%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.s span{color:var(--dim);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.s.on,.s:hover{background:#2b3b52}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:2px 0 12px}
.chip{font:inherit;font-size:12px;color:var(--prompt);background:var(--bar);border:1px solid #243041;border-radius:999px;padding:3px 10px;cursor:pointer}
.chip:hover{border-color:var(--prompt);background:#2b3b52}
</style></head><body>
<!-- Cyber Radiant Navigation Buttons -->
<style>
  .home-buttons {
    position: fixed;
    top: calc(env(safe-area-inset-top, 0px) + 12px);
    right: 14px;
    z-index: 99999;

    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .home-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    padding: 10px 16px;

    font: 800 14px/1 system-ui, sans-serif;
    text-decoration: none;
    white-space: nowrap;
    color: #000000;

    background: linear-gradient(
      120deg,
      #00f5ff,
      #00ff9d,
      #aaff00,
      #00d9ff
    );

    background-size: 300% 300%;
    border: 1px solid #00f5ff;
    border-radius: 999px;

    box-shadow:
      0 0 6px #00f5ff,
      0 0 14px rgba(0, 255, 200, .65),
      0 0 28px rgba(0, 200, 255, .4);

    animation: cyberGlow 4s ease infinite;
    transition: transform .25s ease, box-shadow .25s ease;
  }

  .home-btn:hover {
    transform: translateY(-2px) scale(1.04);

    box-shadow:
      0 0 10px #00f5ff,
      0 0 22px #00ff9d,
      0 0 40px rgba(0, 200, 255, .8);
  }

  .home-btn:focus-visible {
    outline: 3px solid #00f5ff;
    outline-offset: 4px;
  }

  @keyframes cyberGlow {
    0%   { background-position: 0% 50%; }
    50%  { background-position: 100% 50%; }
    100% { background-position: 0% 50%; }
  }

  body {
    padding-top: 68px !important;
  }

  @media (max-width: 480px) {
    .home-buttons {
      right: 8px;
      gap: 6px;
    }

    .home-btn {
      padding: 9px 11px;
      font-size: 12px;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .home-btn {
      animation: none;
      transition: none;
    }
  }
</style>

<div class="home-buttons">
  <a class="home-btn" href="https://csr.freedev.app/">
    ← CSR - Home Page
  </a>

  <a class="home-btn" href="https://csr.freedev.app/tools">
    ← Back to Tools
  </a>
</div>

<div class="bar"><span>Web Terminal: commands run on the server. Ctrl+C cancels, Ctrl+L clears.</span><a id="lo" role="button" tabindex="0">Log out</a></div>
<div id="term" onclick="if(!getSelection().toString())inp.focus()">
<div id="chips" class="chips" aria-label="Quick commands"></div>
<div id="out"></div>
<div class="row"><span class="p" id="ps"></span><input id="inp" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Command input" autofocus></div>
<div id="sug" role="listbox" hidden></div>
</div>
<script>
var TOKEN="__TOKEN__", cwd=__CWD__, SUG=__SUGGEST__;
var sug=document.getElementById('sug'), sl=[], si=-1;
function sugHide(){sl=[];si=-1;sug.hidden=true;sug.textContent=''}
function sugPick(i){inp.value=sl[i][0];sugHide();inp.focus()}
function sugMove(d){si=(si+d+sl.length)%sl.length;for(var i=0;i<sug.children.length;i++)sug.children[i].classList.toggle('on',i===si);sug.children[si].scrollIntoView({block:'nearest'})}
function sugUpdate(){
  var v=inp.value.replace(/^\\s+/,'').toLowerCase();
  if(!v){sugHide();return}
  var a=[],b=[];
  SUG.forEach(function(x){var c=x[0].toLowerCase(); if(c===v)return;
    if(c.indexOf(v)===0)a.push(x); else if((c+' '+x[1].toLowerCase()).indexOf(v)>-1)b.push(x)});
  sl=a.concat(b).slice(0,8); si=-1; sug.textContent='';
  sl.forEach(function(x,i){
    var d=document.createElement('div'); d.className='s'; d.setAttribute('role','option');
    var c=document.createElement('b'); c.textContent=x[0];
    var p=document.createElement('span'); p.textContent=x[1];
    d.append(c,p); d.onmousedown=function(e){e.preventDefault();sugPick(i)}; sug.appendChild(d)});
  sug.hidden=!sl.length;
}

var out=document.getElementById('out'), inp=document.getElementById('inp'), term=document.getElementById('term'), ps=document.getElementById('ps');
var hist=[], hi=0, ctl=null;
function setPrompt(){ps.textContent=cwd+'$'}
function add(t,c){var d=document.createElement('div');d.className='l '+(c||'');d.textContent=t;out.appendChild(d);term.scrollTop=term.scrollHeight;return d}
function clean(raw){
  raw=raw.replace(/\\x1b\\[[0-9;?]*[A-Za-z]/g,'').replace(/\\r\\n/g,'\\n');
  return raw.split('\\n').map(function(l){var p=l.split('\\r');return p[p.length-1]}).join('\\n');
}
async function run(line){
  add(ps.textContent+' '+line,'pr');
  line=line.trim(); if(!line)return;
  hist.push(line); hi=hist.length;
  if(/^(cls|clear)$/i.test(line)){out.innerHTML='';return}
  ctl=new AbortController(); inp.disabled=true;
  var el=add(''), buf='';
  try{
    var r=await fetch('/run',{method:'POST',headers:{'x-token':TOKEN,'content-type':'application/json'},body:JSON.stringify({cmd:line}),signal:ctl.signal});
    if(r.status===401||r.status===403){el.className='l err';el.textContent='Session expired. Reload the page and log in again.';return}
    if(!r.ok){el.className='l err';el.textContent='Request refused ('+r.status+').';return}
    cwd=decodeURIComponent(r.headers.get('x-cwd')||cwd);
    var rd=r.body.getReader(), dec=new TextDecoder(), timer=null;
    function paint(){timer=null;el.textContent=clean(buf);term.scrollTop=term.scrollHeight}
    for(;;){var x=await rd.read(); if(x.done)break;
      buf+=dec.decode(x.value,{stream:true});
      if(!timer)timer=setTimeout(paint,100)}   // throttled redraw, no size cap
    buf+=dec.decode(); clearTimeout(timer); paint(); // final full render
  }catch(e){
    if(e.name==='AbortError')add('^C','dim'); else{el.className='l err';el.textContent='Cannot reach the server. It may be restarting or asleep; wait a moment and reload.'}
  }finally{ctl=null;inp.disabled=false;setPrompt();inp.focus();term.scrollTop=term.scrollHeight}
}
function logout(){fetch('/logout',{method:'POST',headers:{'x-token':TOKEN}}).finally(function(){location.reload()})}
document.getElementById('lo').addEventListener('click',logout);
document.getElementById('lo').addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();logout()}});
inp.addEventListener('input',sugUpdate);
inp.addEventListener('blur',function(){setTimeout(sugHide,120)});
inp.addEventListener('keydown',function(e){
  if(sl.length){
    if(e.key==='ArrowDown'){e.preventDefault();return sugMove(1)}
    if(e.key==='ArrowUp'){e.preventDefault();return sugMove(-1)}
    if(e.key==='Tab'){e.preventDefault();return sugPick(si<0?0:si)}
    if(e.key==='Enter'&&si>=0){e.preventDefault();return sugPick(si)}
    if(e.key==='Escape'){return sugHide()}
  }
  if(e.key==='Enter'){sugHide();var v=inp.value;inp.value='';run(v)}
  else if(e.key==='ArrowUp'){e.preventDefault();if(hi>0)inp.value=hist[--hi]}
  else if(e.key==='ArrowDown'){e.preventDefault();inp.value=hi<hist.length-1?hist[++hi]:(hi=hist.length,'')}
  else if(e.ctrlKey&&e.key.toLowerCase()==='l'){e.preventDefault();out.innerHTML=''}
});
document.addEventListener('keydown',function(e){
  if(e.ctrlKey&&e.key.toLowerCase()==='c'&&ctl&&!getSelection().toString()){e.preventDefault();ctl.abort()}
});
var chips=document.getElementById('chips');
SUG.filter(function(x){return x[2]}).slice(0,14).forEach(function(x){
  var b=document.createElement('button'); b.type='button'; b.className='chip'; b.textContent=x[2]; b.title=x[1]+' : '+x[0];
  b.onclick=function(){inp.value=x[0];sugHide();inp.focus()};
  chips.appendChild(b)});
setPrompt(); add('Connected. Click a quick command above to fill it in, or start typing (try: ping, ipconfig, dns, curl) to see suggestions.','dim');
</script></body></html>`;

function killTree(child) {
  try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} }
}

function loginPage(res, code, msg) {
  send(res, code, 'text/html; charset=utf-8', LOGIN.replace('__ERR__', () => msg ? '<div class="e">' + msg + '</div>' : ''));
}

// ---------- server ----------
const server = http.createServer((req, res) => {
  const url = req.url.split('?')[0];

  // Health check for Render (no auth, reveals nothing).
  if (req.method === 'GET' && url === '/healthz') return send(res, 200, 'text/plain', 'ok');

  // Same-origin page that embeds the terminal: https://YOUR-SERVICE.onrender.com/portal
  // Needs webterminal.html next to this file. No FRAME_ANCESTORS setting required.
  if (req.method === 'GET' && (url === '/portal' || url === '/portal/')) {
    let html;
    try { html = fs.readFileSync(path.join(__dirname, 'webterminal.html')); }
    catch { return send(res, 404, 'text/plain', 'webterminal.html not found next to terminal.js'); }
    return send(res, 200, 'text/html; charset=utf-8', html, {
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    });
  }

  if (ALLOWED_HOSTS.length) {
    const h = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
    if (!ALLOWED_HOSTS.includes(h)) return send(res, 403, 'text/plain', 'forbidden');
  }

  if (req.method === 'GET' && url === '/') {
    const s = getSession(req);
    if (!s) return loginPage(res, 200, '');
    return send(res, 200, 'text/html; charset=utf-8',
      PAGE.replace('__TOKEN__', () => s.csrf).replace('__CWD__', () => JSON.stringify(s.cwd)).replace('__SUGGEST__', () => JSON.stringify(SUGGEST)));
  }

  if (req.method === 'POST' && url === '/login') {
    return readBody(req, 4096, body => {
      const now = Date.now(), ip = clientIp(req), f = fails.get(ip) || { n: 0, until: 0 };
      if (f.until > now || globalLock > now) return loginPage(res, 429, 'Too many attempts. Try again later.');
      const pw = new URLSearchParams(body).get('password') || '';
      if (passwordOk(pw)) {
        fails.delete(ip);
        const id = crypto.randomBytes(24).toString('hex');
        sessions.set(id, { csrf: crypto.randomBytes(16).toString('hex'), cwd: START_CWD, exp: now + SESSION_MS });
        return send(res, 302, 'text/plain', '', {
          location: '/',
          'set-cookie': 'wt_session=' + id + '; HttpOnly; SameSite=' + SAMESITE + '; Path=/; Max-Age=' + SESSION_MS / 1000 + (isHttps(req) || SAMESITE === 'None' ? '; Secure' : '')
        });
      }
      if (++f.n >= 5) { f.until = now + 15 * 60000; f.n = 0; }
      fails.set(ip, f);
      globalFails = globalFails.filter(t => t > now - 600000); globalFails.push(now);
      if (globalFails.length > 50) globalLock = now + 5 * 60000;
      setTimeout(() => loginPage(res, 401, 'Wrong password.'), 1000);
    });
  }

  if (req.method === 'POST' && url === '/logout') {
    const s = getSession(req);
    if (s && req.headers['x-token'] === s.csrf) sessions.delete(s.id);
    return send(res, 200, 'text/plain', 'bye', { 'set-cookie': 'wt_session=; HttpOnly; SameSite=' + SAMESITE + '; Path=/; Max-Age=0' + (SAMESITE === 'None' ? '; Secure' : '') });
  }

  if (req.method === 'POST' && url === '/run') {
    const s = getSession(req);
    if (!s) return send(res, 401, 'text/plain', 'login required');
    if (req.headers['x-token'] !== s.csrf) return send(res, 403, 'text/plain', 'bad token');
    return readBody(req, 100000, body => {
      let cmd = '';
      try { cmd = String(JSON.parse(body).cmd || '').trim(); } catch {}
      const head = { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
      if (!cmd) { res.writeHead(200, { ...head, 'x-cwd': encodeURIComponent(s.cwd) }); return res.end(); }

      // "cd" must change this session's working directory.
      const m = /^cd(?:\s+(.*))?$/i.exec(cmd);
      if (m) {
        let t = (m[1] || '').trim().replace(/^["']|["']$/g, '') || os.homedir();
        if (t === '~' || t.startsWith('~/')) t = path.join(os.homedir(), t.slice(1));
        const next = path.resolve(s.cwd, t);
        let msg = '';
        try { if (fs.statSync(next).isDirectory()) s.cwd = next; else msg = 'Not a directory: ' + t; }
        catch { msg = 'No such file or directory: ' + t; }
        res.writeHead(200, { ...head, 'x-cwd': encodeURIComponent(s.cwd) });
        return res.end(msg);
      }

      // curl's progress meter redraws one line with carriage returns and hides the response body.
      // Make curl silent (errors still shown) unless the user already chose -s/--silent.
      if (/^curl\s/i.test(cmd) && !/(^|\s)(-[a-zA-Z]*s[a-zA-Z]*|--silent)(\s|$)/.test(cmd)) {
        cmd = cmd.replace(/^curl\s+/i, 'curl -sS ');
      }

      res.writeHead(200, { ...head, 'x-cwd': encodeURIComponent(s.cwd) });
      const env = { ...process.env, TERM: 'dumb' };
      delete env.TERMINAL_PASSWORD;   // never expose the login password to commands
      const child = spawn(cmd, { shell: SHELL, cwd: s.cwd, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
      let timedOut = false;
      const timer = TIMEOUT > 0 ? setTimeout(() => { timedOut = true; killTree(child); }, TIMEOUT * 1000) : null;
      child.stdout.on('data', d => res.write(d));
      child.stderr.on('data', d => res.write(d));
      child.on('error', e => { res.write('Error: ' + e.message + '\n'); res.end(); });
      child.on('close', code => {
        if (timer) clearTimeout(timer);
        if (timedOut) res.write('\n[stopped: exceeded ' + TIMEOUT + 's time limit]');
        else if (code) res.write('\n[exit code ' + code + ']');
        res.end();
      });
      // Browser cancelled (Ctrl+C) or tab closed: stop the process.
      res.on('close', () => { if (timer) clearTimeout(timer); if (child.exitCode === null) killTree(child); });
    });
  }

  send(res, 404, 'text/plain', 'not found');
});

server.listen(PORT, HOST, () => {
  console.log('Web Terminal listening on ' + HOST + ':' + PORT + ' (password protected).');
});
