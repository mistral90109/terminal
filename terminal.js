// Web Terminal: one file, no npm packages. Run:  node terminal.js
// Then open the URL it prints. Runs REAL commands (ping, curl, ipconfig, dir ...) on this computer.
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto'), { spawn } = require('child_process');

const PORT = +process.env.PORT || 8080, HOST = '127.0.0.1';
const TOKEN = crypto.randomBytes(16).toString('hex');
const WIN = process.platform === 'win32';
let cwd = os.homedir();

const SUGGEST = [
  // Network & connectivity
  ['ipconfig', 'Display IP configuration'],
  ['ipconfig /all', 'Show complete network information'],
  ['ipconfig /release', 'Release current DHCP IP (drops network)'],
  ['ipconfig /renew', 'Request a new DHCP IP'],
  ['ipconfig /flushdns', 'Clear DNS cache'],
  ['ping 8.8.8.8', 'Test connectivity'],
  ['tracert google.com', 'Trace network route'],
  ['nslookup google.com', 'DNS lookup'],
  ['netstat -ano', 'Show active connections and PIDs'],
  ['arp -a', 'Display ARP table'],
  ['route print', 'Display routing table'],
  ['getmac /v', 'Display MAC addresses'],
  // System information
  ['systeminfo', 'Complete system information'],
  ['hostname', 'Display computer name'],
  ['whoami', 'Show current user'],
  ['whoami /all', 'Show user privileges and groups'],
  ['tasklist', 'List running processes'],
  ['tasklist /svc', 'Show processes and associated services'],
  ['driverquery', 'List installed drivers'],
  ['ver', 'Display Windows version'],
  ['wmic bios get serialnumber', 'BIOS serial number (where WMIC exists)'],
  ['set', 'Display environment variables'],
  // Security & auditing
  ['net user', 'List local user accounts'],
  ['net localgroup administrators', 'List local administrators'],
  ['net accounts', 'Display account policies'],
  ['net share', 'List shared folders'],
  ['auditpol /get /category:*', 'Display audit policies (needs admin)'],
  ['gpresult /r', 'Display applied Group Policies'],
  ['secedit /export /cfg security.cfg', 'Export local security policy (needs admin)'],
  ['manage-bde -status', 'Check BitLocker status (needs admin)'],
  ['sfc /scannow', 'Scan and repair system files (admin, slow)'],
  ['DISM /Online /Cleanup-Image /RestoreHealth', 'Repair Windows image (admin, slow)'],
  // Process & service management
  ['taskkill /PID 1234 /F', 'Force-close a process by PID (edit the PID)'],
  ['taskkill /IM notepad.exe /F', 'Terminate Notepad'],
  ['sc query', 'List services'],
  ['sc queryex type= service state= all', 'Detailed service information'],
  ['net start', 'List running services'],
  ['services.msc', 'Open Services Manager (opens a window)'],
  ['eventvwr.msc', 'Open Event Viewer (opens a window)'],
  ['resmon', 'Open Resource Monitor (opens a window)'],
  // Files & disks
  ['dir /a', 'Show all files, including hidden'],
  ['tree /f', 'Display directory structure'],
  ['attrib +h filename.txt', 'Hide a file'],
  ['attrib -h filename.txt', 'Unhide a file'],
  ['robocopy source destination /E', 'Copy folders recursively'],
  ['chkdsk C: /scan', 'Scan disk for errors (needs admin)'],
  ['diskpart', 'Manage disks (interactive, may not work here)'],
  ['cipher /w:C:\\', 'WARNING: wipes free space, very slow'],
  ['where notepad', 'Find executable location'],
  // Advanced networking
  ['netsh wlan show profiles', 'List saved Wi-Fi profiles'],
  ['netsh wlan show interfaces', 'Show Wi-Fi interface status'],
  ['netsh wlan show drivers', 'Display wireless driver information'],
  ['netsh advfirewall show allprofiles', 'Check firewall profiles'],
  ['netsh advfirewall firewall show rule name=all', 'List firewall rules'],
  ['pathping google.com', 'Packet loss and route (takes ~4 min)'],
  ['curl -I https://google.com', 'Check HTTP response headers'],
  ['telnet 192.168.1.1 80', 'Test TCP port (needs Telnet Client)'],
  ['Test-NetConnection google.com -Port 443', 'Test TCP port (PowerShell)'],
  // Shortcuts
  ['cls', 'Clear terminal'],
  ['help', 'Display available commands'],
  ['ipconfig /?', 'Display help for a command'],
  ['shutdown /r /t 0', 'WARNING: restarts the PC immediately'],
  ['shutdown /s /t 0', 'WARNING: shuts down the PC immediately'],
  ['shutdown /a', 'Abort scheduled shutdown'],
  ['start .', 'Open current directory (opens a window)'],
  ['ipconfig | clip', 'Copy command output to clipboard']
];

const PAGE = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Terminal</title>
<style>
:root{--bg:#10151c;--bar:#18202b;--fg:#d7dee8;--dim:#7d8a9c;--prompt:#5cc8e8;--err:#ff7b72}
*{box-sizing:border-box}html,body{height:100%;margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-monospace,"Cascadia Code",Consolas,Menlo,monospace}
.bar{height:34px;display:flex;align-items:center;padding:0 14px;background:var(--bar);color:var(--dim);font-size:13px;border-bottom:1px solid #243041}
#term{height:calc(100% - 34px);overflow-y:auto;padding:12px 16px 40px;cursor:text}
.l{white-space:pre-wrap;word-break:break-word;min-height:1.5em}.dim{color:var(--dim)}.err{color:var(--err)}.pr{color:var(--prompt)}
.row{display:flex;gap:8px}.row .p{color:var(--prompt);white-space:pre;flex:none}
#inp{flex:1;min-width:0;background:transparent;border:0;outline:0;color:var(--fg);font:inherit;caret-color:var(--prompt)}
:focus-visible{outline:2px solid var(--prompt);outline-offset:2px}
#sug{margin:4px 0 0;border:1px solid #243041;background:var(--bar);max-width:680px}
.s{display:flex;gap:18px;padding:4px 10px;cursor:pointer;align-items:baseline}
.s b{color:var(--prompt);font-weight:400;flex:none}
.s span{color:var(--dim);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.s.on,.s:hover{background:#2b3b52}
</style></head><body>
<div class="bar">Web Terminal: real commands run on your computer. Ctrl+C cancels, Ctrl+L clears.</div>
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
  var v=inp.value.replace(/^\s+/,'').toLowerCase();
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
function setPrompt(){ps.textContent=cwd+'>'}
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
    if(!r.ok){el.className='l err';el.textContent='Request refused ('+r.status+'). Reload the page using the URL printed by the server.';return}
    cwd=decodeURIComponent(r.headers.get('x-cwd')||cwd);
    var rd=r.body.getReader(), dec=new TextDecoder(), timer=null;
    function paint(){timer=null;el.textContent=clean(buf);term.scrollTop=term.scrollHeight}
    for(;;){var x=await rd.read(); if(x.done)break;
      buf+=dec.decode(x.value,{stream:true});
      if(!timer)timer=setTimeout(paint,100)}   // throttled redraw, no size cap
    buf+=dec.decode(); clearTimeout(timer); paint(); // final full render
  }catch(e){
    if(e.name==='AbortError')add('^C','dim'); else{el.className='l err';el.textContent='Cannot reach the local server. Is "node terminal.js" still running?'}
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
setPrompt(); add('Connected. Try:  ping google.com   curl -I https://example.com   nslookup github.com','dim');
</script></body></html>`;

function killTree(child) {
  try {
    if (WIN) spawn('taskkill', ['/pid', String(child.pid), '/f', '/t']);
    else process.kill(-child.pid, 'SIGKILL');
  } catch {}
}

const server = http.createServer((req, res) => {
  // Block DNS-rebinding: only accept our own host name.
  if (req.headers.host !== `${HOST}:${PORT}` && req.headers.host !== `localhost:${PORT}`) {
    res.writeHead(403); return res.end('forbidden');
  }
  if (req.method === 'GET' && req.url === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    return res.end(PAGE.replace('__TOKEN__', () => TOKEN).replace('__CWD__', () => JSON.stringify(cwd)).replace('__SUGGEST__', () => JSON.stringify(SUGGEST)));
  }
  if (req.method === 'POST' && req.url === '/run') {
    if (req.headers['x-token'] !== TOKEN) { res.writeHead(403); return res.end('bad token'); }
    let body = '';
    req.on('data', c => { body += c; if (body.length > 100000) req.destroy(); });
    req.on('end', () => {
      let cmd = '';
      try { cmd = String(JSON.parse(body).cmd || '').trim(); } catch {}
      const head = { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' };
      if (!cmd) { res.writeHead(200, { ...head, 'x-cwd': encodeURIComponent(cwd) }); return res.end(); }

      // "cd" must change the server-side working directory.
      const m = /^cd(?:\s+\/d)?(?:\s+(.*))?$/i.exec(cmd);
      if (m) {
        let t = (m[1] || '').trim().replace(/^["']|["']$/g, '') || os.homedir();
        if (t === '~' || t.startsWith('~/') || t.startsWith('~\\')) t = path.join(os.homedir(), t.slice(1));
        const next = path.resolve(cwd, t);
        let msg = '';
        try { if (fs.statSync(next).isDirectory()) cwd = next; else msg = 'Not a directory: ' + t; }
        catch { msg = 'The system cannot find the path specified: ' + t; }
        res.writeHead(200, { ...head, 'x-cwd': encodeURIComponent(cwd) });
        return res.end(msg);
      }

      // curl's progress meter redraws one line with carriage returns and hides the body that has no
      // trailing newline. Make curl silent (errors still shown) unless the user already chose -s/--silent.
      if (/^curl(\.exe)?\s/i.test(cmd) && !/(^|\s)(-[a-zA-Z]*s[a-zA-Z]*|--silent)(\s|$)/.test(cmd)) {
        cmd = cmd.replace(/^(curl(?:\.exe)?)\s+/i, '$1 -sS ');
      }

      res.writeHead(200, { ...head, 'x-cwd': encodeURIComponent(cwd) });
      const ps = WIN && /^[A-Za-z]+-[A-Za-z]+(\s|$)/.test(cmd); // PowerShell cmdlets such as Test-NetConnection
      const child = ps
        ? spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '[Console]::OutputEncoding=[Text.Encoding]::UTF8; ' + cmd], { cwd, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
        : WIN
        ? spawn('cmd.exe', ['/d', '/s', '/c', '"chcp 65001>nul & ' + cmd + '"'], { cwd, windowsVerbatimArguments: true, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
        : spawn(cmd, { shell: true, cwd, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
      child.stdout.on('data', d => res.write(d));
      child.stderr.on('data', d => res.write(d));
      child.on('error', e => { res.write('Error: ' + e.message + '\n'); res.end(); });
      child.on('close', code => { if (code) res.write('\n[exit code ' + code + ']'); res.end(); });
      // Browser cancelled (Ctrl+C) or tab closed: stop the process.
      res.on('close', () => { if (child.exitCode === null) killTree(child); });
    });
    return;
  }
  res.writeHead(404); res.end('not found');
});

server.listen(PORT, HOST, () => {
  console.log('\nWeb Terminal is running (local only).\nOpen: http://localhost:' + PORT + '/\nPress Ctrl+C here to stop.\n');
});
