// Web Terminal for Render.com: one file, no npm packages. Linux shell, no password required.
// Optional env vars: PORT (Render sets it), CMD_TIMEOUT_SEC (default 300, 0 = no limit),
//                    ALLOWED_HOSTS (comma list, e.g. "term.example.com,web-terminal.onrender.com")
// WARNING: anyone with the URL gets a shell on this server. Do not expose this publicly without protection.
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto'), { spawn } = require('child_process');

const PORT = +process.env.PORT || 10000, HOST = '0.0.0.0';
const TIMEOUT = process.env.CMD_TIMEOUT_SEC === undefined ? 300 : +process.env.CMD_TIMEOUT_SEC;
const ALLOWED_HOSTS = (process.env.ALLOWED_HOSTS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const SESSION_MS = 12 * 3600 * 1000;
const START_CWD = process.cwd();
const SHELL = fs.existsSync('/bin/bash') ? '/bin/bash' : true;

// ---------- sessions ----------
const sessions = new Map();          // id -> { csrf, cwd, exp }
setInterval(() => { const t = Date.now(); for (const [k, v] of sessions) if (v.exp < t) sessions.delete(k); }, 600000).unref();

const isHttps = req => req.headers['x-forwarded-proto'] === 'https';

function getSession(req) {
  const m = /(?:^|;\s*)wt_session=([a-f0-9]{48})/.exec(req.headers.cookie || '');
  const s = m && sessions.get(m[1]);
  if (!s) return null;
  if (s.exp < Date.now()) { sessions.delete(m[1]); return null; }
  s.id = m[1];
  return s;
}

function newSession() {
  const id = crypto.randomBytes(24).toString('hex');
  const s = { csrf: crypto.randomBytes(16).toString('hex'), cwd: START_CWD, exp: Date.now() + SESSION_MS };
  sessions.set(id, s);
  s.id = id;
  return s;
}

function send(res, code, type, body, extra) {
  res.writeHead(code, Object.assign({
    'content-type': type,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
  }, extra || {}));
  res.end(body);
}

function readBody(req, limit, cb) {
  let body = '';
  req.on('data', c => { body += c; if (body.length > limit) req.destroy(); });
  req.on('end', () => cb(body));
}

// ---------- suggestions (Linux) ----------
const SUGGEST = [
  ['pwd', 'Show current directory'],
  ['ls -la', 'List all files with details'],
  ['tree -L 2', 'Directory tree, 2 levels (if installed)'],
  ['du -sh *', 'Size of each item here'],
  ['whoami', 'Show current user'],
  ['id', 'Show user and group IDs'],
  ['uname -a', 'Kernel and system info'],
  ['cat /etc/os-release', 'Linux distribution info'],
  ['hostname', 'Display server name'],
  ['uptime', 'How long the server has been up'],
  ['df -h', 'Disk usage'],
  ['free -m', 'Memory usage in MB'],
  ['ps aux', 'List running processes'],
  ['top -bn1 | head -20', 'Top processes snapshot'],
  ['nproc', 'Number of CPU cores'],
  ['ip addr', 'Network interfaces and IPs (if installed)'],
  ['ss -tulpn', 'Listening ports (if installed)'],
  ['cat /etc/resolv.conf', 'DNS resolver configuration'],
  ['curl -I https://google.com', 'Check HTTP response headers'],
  ['curl https://ifconfig.me', 'Show server public IP'],
  ['curl -s https://example.com', 'Fetch a web page'],
  ['nslookup google.com', 'DNS lookup (if installed)'],
  ['dig google.com', 'DNS lookup (if installed)'],
  ['ping -c 4 8.8.8.8', 'Test connectivity (may be blocked on Render)'],
  ['traceroute google.com', 'Trace network route (if installed)'],
  ['wget -qO- https://example.com', 'Download a page to the screen'],
  ['node -v', 'Node.js version'],
  ['npm -v', 'npm version'],
  ['python3 --version', 'Python version (if installed)'],
  ['git --version', 'Git version'],
  ['env | sort', 'Environment variables'],
  ['which curl', 'Find an executable'],
  ['date', 'Server date and time'],
  ['cal', 'Show calendar (if installed)'],
  ['clear', 'Clear terminal'],
  ['help', 'Bash built-in commands']
];

// ---------- page ----------
const PAGE = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Terminal</title>
<style>
:root{--bg:#10151c;--bar:#18202b;--fg:#d7dee8;--dim:#7d8a9c;--prompt:#5cc8e8;--err:#ff7b72}
*{box-sizing:border-box}html,body{height:100%;margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-monospace,"Cascadia Code",Consolas,Menlo,monospace}
.bar{height:34px;display:flex;align-items:center;gap:12px;padding:0 14px;background:var(--bar);color:var(--dim);font-size:13px;border-bottom:1px solid #243041}
.bar span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#term{height:calc(100% - 34px);overflow-y:auto;padding:12px 16px 40px;cursor:text}
.l{white-space:pre-wrap;word-break:break-word;min-height:1.5em}.dim{color:var(--dim)}.err{color:var(--err)}.pr{color:var(--prompt)}
.row{display:flex;gap:8px}.row .p{color:var(--prompt);white-space:pre;flex:none;max-width:60%;overflow:hidden;text-overflow:ellipsis}
#inp{flex:1;min-width:0;background:transparent;border:0;outline:0;color:var(--fg);font:inherit;caret-color:var(--prompt)}
:focus-visible{outline:2px solid var(--prompt);outline-offset:2px}
#sug{margin:4px 0 0;border:1px solid #243041;background:var(--bar);max-width:680px}
.s{display:flex;gap:18px;padding:4px 10px;cursor:pointer;align-items:baseline}
.s b{color:var(--prompt);font-weight:400;flex:none}
.s span{color:var(--dim);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.s.on,.s:hover{background:#2b3b52}
</style></head><body>
<div class="bar"><span>Web Terminal: commands run on the server. Ctrl+C cancels, Ctrl+L clears.</span></div>
<div id="term" onclick="if(!getSelection().toString())inp.focus()">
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
    if(r.status===401||r.status===403){location.reload();return}
    if(!r.ok){el.className='l err';el.textContent='Request refused ('+r.status+').';return}
    cwd=decodeURIComponent(r.headers.get('x-cwd')||cwd);
    var rd=r.body.getReader(), dec=new TextDecoder(), timer=null;
    function paint(){timer=null;el.textContent=clean(buf);term.scrollTop=term.scrollHeight}
    for(;;){var x=await rd.read(); if(x.done)break;
      buf+=dec.decode(x.value,{stream:true});
      if(!timer)timer=setTimeout(paint,100)}
    buf+=dec.decode(); clearTimeout(timer); paint();
  }catch(e){
    if(e.name==='AbortError')add('^C','dim'); else{el.className='l err';el.textContent='Cannot reach the server. It may be restarting or asleep; wait a moment and reload.'}
  }finally{ctl=null;inp.disabled=false;setPrompt();inp.focus();term.scrollTop=term.scrollHeight}
}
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
setPrompt(); add('Connected. Try:  ls -la   curl -I https://example.com   uname -a   df -h','dim');
</script></body></html>`;

function killTree(child) {
  try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} }
}

// ---------- server ----------
const server = http.createServer((req, res) => {
  const url = req.url.split('?')[0];

  // Health check for Render (no auth, reveals nothing).
  if (req.method === 'GET' && url === '/healthz') return send(res, 200, 'text/plain', 'ok');

  if (ALLOWED_HOSTS.length) {
    const h = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
    if (!ALLOWED_HOSTS.includes(h)) return send(res, 403, 'text/plain', 'forbidden');
  }

  if (req.method === 'GET' && url === '/') {
    let s = getSession(req);
    const isNew = !s;
    if (!s) s = newSession();
    const headers = isNew ? {
      'set-cookie': 'wt_session=' + s.id + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + SESSION_MS / 1000 + (isHttps(req) ? '; Secure' : '')
    } : {};
    return send(res, 200, 'text/html; charset=utf-8',
      PAGE.replace('__TOKEN__', () => s.csrf).replace('__CWD__', () => JSON.stringify(s.cwd)).replace('__SUGGEST__', () => JSON.stringify(SUGGEST)),
      headers);
  }

  if (req.method === 'POST' && url === '/run') {
    let s = getSession(req);
    if (!s) return send(res, 401, 'text/plain', 'session required');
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
  console.log('Web Terminal listening on ' + HOST + ':' + PORT + ' (no password).');
});
