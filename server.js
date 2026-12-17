const fs = require('fs');
const path = require('path');
const express = require('express');
const wiegine = require('fca-mafiya');
const WebSocket = require('ws');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 8080;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const DATA_DIR = process.env.DATA_DIR || __dirname;
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const AUDIT_FILE = path.join(DATA_DIR, 'audit.json');
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');
const users = loadUsers();
for (const u of Object.values(users)) { if (u.approved === undefined) u.approved = true; if (!u.status) u.status = u.approved ? 'approved' : 'pending'; }
const sessions = new Map();
const userStats = new Map();
const auditLogs = loadJson(AUDIT_FILE, []);
const settings = loadJson(SETTINGS_FILE, { announcement: '', maintenance: false });
function loadJson(file, fallback) { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } }
function saveJson(file, value) { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(file, JSON.stringify(value, null, 2), { mode: 0o600 }); }
function audit(actor, action, details='') { auditLogs.unshift({ at: Date.now(), actor, action, details: String(details).slice(0, 500) }); if (auditLogs.length > 1000) auditLogs.length = 1000; saveJson(AUDIT_FILE, auditLogs); }
function esc(value='') { return String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function loadUsers() {
  try { return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); } catch { return {}; }
}
function saveUsers() { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), { mode: 0o600 }); }
function parseCookies(header = '') { return Object.fromEntries(header.split(';').map(v => v.trim()).filter(Boolean).map(v => { const i=v.indexOf('='); return [v.slice(0,i), decodeURIComponent(v.slice(i+1))]; })); }
function sign(value) { return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('hex'); }
function getUserFromCookie(header) { const token = parseCookies(header).sid; if (!token) return null; const [id, sig] = token.split('.'); if (!id || !sig) return null; const a=Buffer.from(sig); const b=Buffer.from(sign(id)); if(a.length!==b.length || !crypto.timingSafeEqual(a,b)) return null; return sessions.get(id) || null; }
function issueSession(res, user) { const id=crypto.randomBytes(32).toString('hex'); sessions.set(id, { id: user.id, username: user.username, role: user.role || 'user' }); res.setHeader('Set-Cookie', `sid=${encodeURIComponent(id+'.'+sign(id))}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`); }
function requireAuth(req,res,next) { const user=getUserFromCookie(req.headers.cookie); if(!user) return res.redirect('/auth'); if(user.role !== 'admin' && (!users[user.username] || users[user.username].disabled || users[user.username].approved !== true)) return res.status(403).send('Account unavailable. Please contact the administrator.'); if(settings.maintenance && user.role !== 'admin') return res.status(503).send('Website is under maintenance. Please try again later.'); req.user=user; next(); }
function requireAdmin(req,res,next) { const user=getUserFromCookie(req.headers.cookie); if(!user || user.role !== 'admin') return res.redirect('/pooradmin'); req.admin=user; next(); }
function broadcastAnnouncement(message) { if (typeof wss !== 'undefined') wss.clients.forEach(client => { if (client.readyState === WebSocket.OPEN && client.userId) client.send(JSON.stringify({type:'announcement', message})); }); }
function sendUserTasks(ws, userId) { const list=[...tasks.values()].filter(t=>t.userId===userId).map(t=>({taskId:t.taskId,threadID:t.messageData.threadID,startedAt:t.startedAt,logs:(t.logs||[]).slice(-80),lastMessage:t.lastMessage||'',lastResult:t.lastResult||'waiting'})); if(ws.readyState===WebSocket.OPEN) ws.send(JSON.stringify({type:'my_tasks',tasks:list})); }

/* ================= GLOBAL STATE ================= */

const tasks = new Map(); // Map<taskId, task>
let startTime = Date.now();
if (Object.keys(users).length) saveUsers();

const monitorData = {
  activeTasks: 0,
  totalSent: 0
};

/* ================= TASK CLASSES ================= */

class TaskConfig {
  constructor(delay, cookies) {
    this.delay = parseInt(delay) || 10;
    this.running = true;
    this.cookies = cookies;
  }
}

class TaskMessageData {
  constructor(threadID, messages, hatersName) {
    this.threadID = threadID;
    this.messages = messages;
    this.hatersName = hatersName;
    this.currentIndex = 0;
    this.loopCount = 0;
  }
}

/* ================= RAW SESSION MANAGER ================= */

class RawSessionManager {
  constructor(ws, taskId, totalSessions) {
    this.ws = ws;
    this.taskId = taskId;
    this.totalSessions = totalSessions;

    this.sessions = new Map();
    this.sessionQueue = [];

    this.unhealthyCount = 0;
    this.unhealthyThreshold = Math.max(1, Math.floor(totalSessions * 0.75));
  }

  log(msg) {
    const text = `[Task ${this.taskId}] ${msg}`;
    const task = tasks.get(this.taskId);
    if (task) { task.logs ||= []; task.logs.push({ at: Date.now(), message: String(msg) }); if (task.logs.length > 300) task.logs.shift(); }
    console.log(text);

    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'log', taskId: this.taskId, message: text }));
    }
  }

  checkStopCondition() {
    if (this.unhealthyCount >= this.unhealthyThreshold) {
      this.log(`🛑 Too many unhealthy cookies (${this.unhealthyCount}/${this.totalSessions})`);
      setTimeout(() => stopTask(this.taskId, this.ws, 'Most cookies failed'), 0);
      return true;
    }
    return false;
  }

  async createRawSession(cookie, index, threadID) {
    return new Promise((resolve) => {
      this.log(`🔐 Creating session ${index + 1}`);

      wiegine.login(cookie, {
        logLevel: 'silent',
        forceLogin: true
      }, (err, api) => {
        if (err || !api) {
          this.unhealthyCount++;
          this.log(`❌ Session ${index + 1} failed`);
          this.checkStopCondition();
          return resolve(null);
        }

        api.getThreadInfo(threadID, (e) => {
          if (e) {
            this.unhealthyCount++;
            this.log(`⚠️ Session ${index + 1} no thread access`);
            this.checkStopCondition();
            return resolve(null);
          }

          this.sessions.set(index, { api, healthy: true });
          this.sessionQueue.push(index);
          this.log(`✅ Session ${index + 1} ready`);
          resolve(api);
        });
      });
    });
  }

  getHealthySessions() {
    const arr = [];
    for (const s of this.sessions.values()) {
      if (s.healthy) arr.push(s.api);
    }
    return arr;
  }
}

/* ================= MESSAGE SENDER ================= */

class RawMessageSender {
  constructor(manager) {
    this.manager = manager;
  }

  async send(api, msg, threadID) {
    return new Promise((resolve) => {
      api.sendMessage(msg, threadID, (err) => {
        if (err) {
          this.manager.log(`❌ Send failed`);
          resolve(false);
        } else {
          resolve(true);
        }
      });
    });
  }

  async sendMessage(finalMsg, threadID) {
    const sessions = this.manager.getHealthySessions();
    if (sessions.length === 0) return false;

    for (const api of sessions) {
      if (await this.send(api, finalMsg, threadID)) {
        this.manager.log(`✅ Message sent`);
        return true;
      }
    }
    return false;
  }
}

/* ================= CORE TASK LOGIC ================= */

async function createRawSessions(task) {
  for (let i = 0; i < task.config.cookies.length; i++) {
    await task.rawManager.createRawSession(
      task.config.cookies[i],
      i,
      task.messageData.threadID
    );
  }
  return task.rawManager.getHealthySessions().length > 0;
}

function randomFrom(arr) {
  return arr[Math.floor(Math.random() * arr.length)];
}

async function runTaskLoop(taskId) {
  const task = tasks.get(taskId);
  if (!task || !task.config.running) return;

  const { rawManager, rawSender, messageData } = task;

  if (messageData.currentIndex >= messageData.messages.length) {
    messageData.currentIndex = 0;
    messageData.loopCount++;
    rawManager.log(`🔁 Loop ${messageData.loopCount}`);
  }

  const firstName = messageData.hatersName.length
    ? `${randomFrom(messageData.hatersName)} `
    : "";
  const finalMsg =
    `${firstName}${messageData.messages[messageData.currentIndex]}`;

  task.lastMessage = finalMsg;
  task.lastAttemptAt = Date.now();
  rawManager.log(`📨 Sending message to thread ${messageData.threadID}`);
  const ok = await rawSender.sendMessage(finalMsg, messageData.threadID);
  task.lastResult = ok ? 'sent' : 'failed';
  task.lastSentAt = Date.now();
  rawManager.log(ok ? `✅ Message sent to thread ${messageData.threadID}` : `⚠️ Message delivery failed for thread ${messageData.threadID}`);

  if (ok) {
    messageData.currentIndex++;
    monitorData.totalSent++;
    userStats.set(task.userId, (userStats.get(task.userId) || 0) + 1);
  }
}

/* ================= TASK CONTROL ================= */

function startTask(ws, data, user) {
  const cookies = String(data.cookieContent || '').split('\n').map(l => l.trim()).filter(Boolean);
  const messages = String(data.messageContent || '').split('\n').map(l => l.trim()).filter(Boolean);

  const threadID = String(data.threadID || '').trim();
  const delay = parseInt(data.delay) || 10;

  const haters = String(data.hatersName || '').split(',').map(s => s.trim()).filter(Boolean);
  if (!cookies.length || !messages.length) return ws.send(JSON.stringify({type:'log',message:'Cookie aur message content required hai'}));

  if (!/^\d+$/.test(threadID)) {
    return ws.send(JSON.stringify({ type: 'log', message: '❌ Invalid thread ID' }));
  }

  const taskId = crypto.randomUUID();

  const config = new TaskConfig(delay, cookies);
  const msgData = new TaskMessageData(threadID, messages, haters);
  const manager = new RawSessionManager(ws, taskId, cookies.length);
  const sender = new RawMessageSender(manager);

  const task = {
    taskId,
    userId: user.id,
    username: user.username,
    startedAt: Date.now(),
    config,
    messageData: msgData,
    rawManager: manager,
    rawSender: sender,
    intervalId: null,
    ws,
    logs: []
  };

  tasks.set(taskId, task);
  monitorData.activeTasks = tasks.size;

  manager.log(`🚀 Task started (${taskId})`);
  sendUserTasks(ws, user.id);

  createRawSessions(task).then(ok => {
    if (!ok) return stopTask(taskId, ws, 'No healthy cookies');

    task.intervalId = setInterval(
      () => runTaskLoop(taskId),
      delay * 1000
    );

    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'task_started', taskId }));
    sendUserTasks(ws, user.id);
  });
}

function stopTask(taskId, ws, reason = 'Stopped', userId = null) {
  const task = tasks.get(taskId);
  if (!task) return false;
  if (userId && task.userId !== userId) { if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({type:'log',message:'❌ Access denied: ye aapka thread nahi hai'})); return false; }

  if (task.intervalId) clearInterval(task.intervalId);
  task.config.running = false;
  tasks.delete(taskId);
  monitorData.activeTasks = tasks.size;

  task.rawManager.log(`⏹ Task stopped: ${reason}`);

  const ownerSocket = task.ws;
  if (ownerSocket && ownerSocket.readyState === WebSocket.OPEN) ownerSocket.send(JSON.stringify({ type: 'stopped', taskId, reason }));
  if (ws && ws.readyState === WebSocket.OPEN && ws !== ownerSocket) ws.send(JSON.stringify({type:'stopped',taskId,reason}));
  if (ownerSocket && ownerSocket.userId) sendUserTasks(ownerSocket, ownerSocket.userId);
  if (ws && ws.readyState === WebSocket.OPEN && ws !== ownerSocket && userId) sendUserTasks(ws, userId);
  return true;
}

/* ================= AUTH + EXPRESS ================= */
app.use(express.urlencoded({extended:false, limit:'20kb'}));
function applySharedTheme(page) {
  const source = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  const match = source.match(/\/\* SHARED AESTHETIC THEME START \*\/([\s\S]*?)\/\* SHARED AESTHETIC THEME END \*\//);
  if (!match) return page;
  return page.replace('</head>', `<style>${match[1]}</style></head>`);
}
app.get('/auth', (req,res) => {
  if (getUserFromCookie(req.headers.cookie)) return res.redirect('/');
  const error = esc(req.query.error || '');
  const page = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FAIIZU • Account</title>
<style>
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;font-family:Arial,sans-serif}
body{min-height:100vh;display:grid;place-items:center;padding:22px;background:radial-gradient(circle at 15% 12%,#eadbff 0,transparent 34%),radial-gradient(circle at 90% 85%,#dce7ff 0,transparent 36%),linear-gradient(135deg,#f8f4ff,#f4f6ff);overflow-x:hidden}
.auth-shell{width:min(100%,430px);position:relative;z-index:1}
.auth-brand{text-align:center;margin-bottom:20px;color:#55416f;font-size:12px;font-weight:800;letter-spacing:3px}
.materialContainer{position:relative;width:100%;min-height:510px}
.auth-card{position:absolute;inset:0;background:rgba(255,255,255,.88);border:1px solid rgba(255,255,255,.95);border-radius:25px;padding:36px 32px 30px;box-shadow:0 24px 70px rgba(91,67,135,.16),inset 0 1px 0 #fff;backdrop-filter:blur(18px);transition:transform .55s cubic-bezier(.2,.8,.2,1),opacity .4s;overflow:hidden}
.auth-card:before{content:"";position:absolute;left:0;top:34px;width:5px;height:62px;border-radius:0 5px 5px 0;background:linear-gradient(#bd8aff,#8d60df)}
[hidden]{display:none!important}
.materialContainer.is-register .auth-card{border-color:#d9c1f6;box-shadow:0 26px 75px rgba(120,78,174,.2),inset 0 1px 0 #fff}
.materialContainer.is-register .auth-card:before{background:linear-gradient(#e4a0cf,#a66bf2)}
.auth-title{font-size:29px;letter-spacing:1.6px;font-weight:800;color:#6e4ca3;margin:0 0 8px}
.auth-sub{font-size:13px;color:#8a8298;line-height:1.6;margin:0 0 25px}
.auth-field{position:relative;margin:20px 0 23px}
.auth-field label{display:block;font-size:12px;font-weight:700;letter-spacing:.6px;color:#81758f;margin-bottom:8px}
.auth-field input{width:100%;height:52px;border:1px solid #e4d9f3;border-radius:13px;background:rgba(250,247,255,.9);padding:0 15px;color:#342747;font-size:15px;outline:none;transition:.2s;box-shadow:inset 0 1px 3px #6e4ca30b}
.auth-field input:focus{border-color:#ad7bf1;box-shadow:0 0 0 4px #ad7bf126,0 8px 20px #9565d51c;background:#fff}
.auth-submit{width:100%;height:52px;border:0;border-radius:14px;background:linear-gradient(120deg,#bd83f5,#8c5bd7);color:#fff;font-weight:800;letter-spacing:1.5px;box-shadow:0 10px 24px #9565d545;cursor:pointer;margin-top:10px;transition:.2s}
.auth-submit:hover{transform:translateY(-2px);filter:brightness(1.04)}
.auth-switch{display:block;width:100%;margin-top:17px;border:1px solid #e5d9f5;border-radius:13px;background:#f7f1ff;color:#8055bb;padding:13px;font-weight:700;cursor:pointer}
.auth-error{min-height:20px;color:#d34c78;font-size:12px;text-align:center;margin-top:14px}
.auth-foot{text-align:center;color:#a098aa;font-size:10px;letter-spacing:2px;margin-top:18px}
@media(max-width:480px){body{padding:18px}.materialContainer{min-height:520px}.auth-card{padding:32px 25px 25px;border-radius:21px}.auth-title{font-size:26px}}
</style>
</head>
<body>
<div class="auth-shell">
  <div class="auth-brand">FAIIZU SERVER</div>
  <div class="materialContainer" id="materialContainer">
    <section class="auth-card login" id="loginCard">
      <h1 class="auth-title">WELCOME BACK</h1>
      <p class="auth-sub">Login to your personal workspace</p>
      <form method="post" action="/auth" id="authForm">
        <input type="hidden" name="mode" id="mode" value="login">
        <div class="auth-field"><label for="username">USERNAME</label><input id="username" name="username" type="text" minlength="3" maxlength="24" placeholder="Enter username" required autocomplete="username"></div>
        <div class="auth-field"><label for="password">PASSWORD</label><input id="password" name="password" type="password" minlength="8" placeholder="Enter password" required autocomplete="current-password"></div>
        <div class="auth-field" id="confirmField" hidden><label for="confirmPassword">CONFIRM PASSWORD</label><input id="confirmPassword" type="password" minlength="8" placeholder="Repeat password" autocomplete="new-password"></div>
        <button class="auth-submit" id="submitButton" type="submit">LOGIN</button>
      </form>
      <div class="auth-error">${error || (req.query.status==='pending' ? 'Account created. Approval pending — wait for admin approval before using the dashboard.' : req.query.status==='rejected' ? 'Your account request was not approved. Contact the administrator.' : '')}</div>
      <button class="auth-switch" id="switchButton" type="button">CREATE NEW ACCOUNT</button>
    </section>
  </div>
  <div class="auth-foot">PRIVATE ACCOUNT ACCESS</div>
</div>
<script>
(function(){
  const shell=document.getElementById('materialContainer');
  const mode=document.getElementById('mode');
  const confirmField=document.getElementById('confirmField');
  const confirmPassword=document.getElementById('confirmPassword');
  const password=document.getElementById('password');
  const submit=document.getElementById('submitButton');
  const switchMode=(signup)=>{
    shell.classList.toggle('is-register',signup);
    mode.value=signup?'signup':'login';
    confirmField.hidden=!signup;
    confirmPassword.required=signup;
    confirmPassword.disabled=!signup;
    submit.textContent=signup?'CREATE ACCOUNT':'LOGIN';
    document.querySelector('#loginCard .auth-title').textContent=signup?'CREATE ACCOUNT':'WELCOME BACK';
    document.querySelector('#loginCard .auth-sub').textContent=signup?'Set up your personal workspace':'Login to your personal workspace';
    document.getElementById('switchButton').textContent=signup?'BACK TO LOGIN':'CREATE NEW ACCOUNT';
    if(!signup) confirmPassword.value='';
  };
  document.getElementById('switchButton').addEventListener('click',()=>switchMode(mode.value!=='signup'));
  document.getElementById('authForm').addEventListener('submit',e=>{
    if(mode.value==='signup' && password.value!==confirmPassword.value){
      e.preventDefault(); confirmPassword.setCustomValidity('Passwords do not match'); confirmPassword.reportValidity();
    }
  });
  confirmPassword.addEventListener('input',()=>confirmPassword.setCustomValidity(''));
  if(new URLSearchParams(location.search).get('mode')==='signup') switchMode(true);
})();
</script>
</body></html>`;
  res.type('html').send(page);
});
app.post('/auth', async (req,res) => {
  const username=String(req.body.username||'').trim().toLowerCase(); const password=String(req.body.password||''); const mode=req.body.mode;
  if(!/^[a-z0-9_]{3,24}$/.test(username) || password.length<8) return res.redirect('/auth?error=Username%20or%20password%20format%20invalid');
  if(mode==='signup') {
    if(users[username]) return res.redirect('/auth?error=Username%20already%20exists');
    const salt=crypto.randomBytes(16).toString('hex'); const hash=crypto.scryptSync(password,salt,64).toString('hex');
    users[username]={id:crypto.randomUUID(),username,salt,hash,createdAt:Date.now(),disabled:false,approved:false,status:'pending'}; saveUsers(); audit(username, 'user_signup_pending'); return res.redirect('/auth?status=pending');
  } else if(mode==='login') {
    const user=users[username]; if(!user || user.disabled) return res.redirect('/auth?error=Invalid%20username%20or%20password');
    if(user.approved !== true) return res.redirect('/auth?status='+(user.status==='rejected'?'rejected':'pending'));
    const hash=crypto.scryptSync(password,user.salt,64); if(!crypto.timingSafeEqual(hash,Buffer.from(user.hash,'hex'))) return res.redirect('/auth?error=Invalid%20username%20or%20password');
  } else return res.redirect('/auth?error=Invalid%20request');
  const user=users[username]; issueSession(res,user); audit(username, mode === 'signup' ? 'signup_login' : 'login'); res.redirect('/');
});
app.post('/logout', (req,res)=>{ const sid=parseCookies(req.headers.cookie).sid; if(sid){const id=sid.split('.')[0];sessions.delete(id);} res.setHeader('Set-Cookie','sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'); res.redirect('/auth'); });
app.get('/', requireAuth, (req,res) => { let html=fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8'); if(settings.announcement) html=html.replace('<!-- LIVE MONITOR -->', `<div class="section" style="border:1px solid #3b82f6"><b>ANNOUNCEMENT</b><p>${esc(settings.announcement)}</p></div><!-- LIVE MONITOR -->`); res.type('html').send(html); });
app.get('/pooradmin/task/:id/logs', requireAdmin, (req,res) => {
  const t=tasks.get(String(req.params.id||''));
  if(!t) return res.status(404).json({error:'Thread is no longer running'});
  res.json({taskId:t.taskId,username:t.username,threadID:t.messageData.threadID,startedAt:t.startedAt,lastMessage:t.lastMessage||'',lastResult:t.lastResult||'waiting',lastSentAt:t.lastSentAt||null,logs:(t.logs||[]).slice(-150)});
});

/* ================= ADMIN PANEL ================= */
function adminPage(req, message='') {
  const adminName = esc(req.admin?.username || process.env.ADMIN_USERNAME || 'Admin');
  const allTasks = [...tasks.values()].sort((a,b)=>b.startedAt-a.startedAt);
  const userRows = Object.values(users).sort((a,b)=>b.createdAt-a.createdAt).map(u => `<tr><td>${esc(u.username)}</td><td>${new Date(u.createdAt).toLocaleString()}</td><td>${u.disabled ? 'Blocked' : esc(u.status || (u.approved?'approved':'pending'))}</td><td><form method="post" action="/pooradmin/action"><input type="hidden" name="username" value="${esc(u.username)}">${u.approved!==true?`<button name="action" value="approve">Approve</button> <button class="danger" name="action" value="reject">Reject</button>`:''} <button name="action" value="${u.disabled?'unblock':'block'}">${u.disabled?'Unblock':'Block'}</button> <button class="danger" name="action" value="delete" onclick="return confirm('Delete this account and stop its tasks?')">Delete</button></form></td></tr>`).join('');
  const taskRows = allTasks.map(t => `<tr><td>${esc(t.username)}</td><td>${esc(t.messageData.threadID)}</td><td style="word-break:break-all">${esc(t.taskId)}</td><td>${new Date(t.startedAt).toLocaleString()}</td><td>${t.logs?.length || 0}</td><td><button type="button" onclick="openThreadConsole('${esc(t.taskId)}')">CONSOLE</button><form class="inline" method="post" action="/pooradmin/action"><input type="hidden" name="taskId" value="${esc(t.taskId)}"><button class="danger" name="action" value="stop" onclick="return confirm('Stop this thread?')">STOP / CANCEL</button></form></td></tr>`).join('');
  const logRows = auditLogs.slice(0,80).map(a=>`<tr><td>${new Date(a.at).toLocaleString()}</td><td>${esc(a.actor)}</td><td>${esc(a.action)}</td><td>${esc(a.details)}</td></tr>`).join('');
  const logSelect = allTasks.map(t=>`<option value="${esc(t.taskId)}">${esc(t.username)} — ${esc(t.messageData.threadID)}</option>`).join('');
  return `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>FAIIZU Admin Panel</title><style>*{box-sizing:border-box}body{margin:0;background:#080b13;color:#edf2ff;font:14px Arial;padding:22px}.wrap{max-width:1200px;margin:auto}.top,.card{background:#121a29;border:1px solid #26364f;border-radius:14px;padding:18px;margin-bottom:16px}.top{display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap}h1,h2{color:#72dcff;margin:0 0 14px}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.stat{background:#0a1220;border:1px solid #26364f;padding:16px;border-radius:12px}.stat b{display:block;font-size:26px;color:#72dcff;margin-top:8px}table{width:100%;border-collapse:collapse;min-width:650px}th,td{text-align:left;padding:10px;border-bottom:1px solid #28364a;vertical-align:top}th{color:#8de5ff} .scroll{overflow:auto}button{background:#167fc1;color:white;border:0;border-radius:7px;padding:9px 12px;cursor:pointer;margin:2px}button.danger{background:#b93855}input,textarea{width:100%;background:#080e19;color:white;border:1px solid #34445d;border-radius:8px;padding:11px;margin:6px 0 12px}a{color:#75dcff}.msg{color:#9cf0b4;margin:8px 0}.muted{color:#9aa9bf}form.inline{display:inline} @media(max-width:600px){body{padding:10px}}</style></head><body><main class="wrap"><div class="top"><div><h1>FAIIZU ADMIN</h1><div class="muted">Signed in as ${adminName} · private administration</div></div><div><a href="/">USER PANEL</a> &nbsp; <form class="inline" method="post" action="/logout"><button class="danger">LOGOUT</button></form></div></div>${message?`<p class="msg">${esc(message)}</p>`:''}<section class="card"><h2>Overview</h2><div class="stats"><div class="stat">Total Users<b>${Object.keys(users).length}</b></div><div class="stat">Approved Users<b>${Object.values(users).filter(u=>!u.disabled && u.approved===true).length}</b></div><div class="stat">Pending Approvals<b>${Object.values(users).filter(u=>u.approved!==true && !u.disabled).length}</b></div><div class="stat">Running Threads<b>${tasks.size}</b></div><div class="stat">Messages Sent (runtime)<b>${monitorData.totalSent}</b></div><div class="stat">Server Uptime<b>${Math.floor((Date.now()-startTime)/3600000)}h</b></div></div></section><section class="card"><h2>All Running Threads</h2><div class="scroll"><table><thead><tr><th>Owner</th><th>Thread ID</th><th>Task ID</th><th>Started</th><th>Log lines</th><th>Action</th></tr></thead><tbody>${taskRows || '<tr><td colspan="6">No running threads.</td></tr>'}</tbody></table></div></section><section class="card"><h2>Live Thread Console</h2><p class="muted">Select CONSOLE beside any running thread. This view refreshes automatically while the thread is active.</p><div id="consoleMeta" class="muted">No thread selected.</div><pre id="liveConsole" style="white-space:pre-wrap;max-height:360px;overflow:auto;background:#080e19;padding:12px;border-radius:8px">Select a thread to view its console.</pre><div class="muted" id="lastMessage" style="overflow-wrap:anywhere"></div></section><section class="card"><h2>User Management</h2><div class="scroll"><table><thead><tr><th>Username</th><th>Registered</th><th>Status</th><th>Actions</th></tr></thead><tbody>${userRows || '<tr><td colspan="4">No users yet.</td></tr>'}</tbody></table></div></section><section class="card"><h2>Website Controls</h2><form method="post" action="/pooradmin/action"><label>Announcement (shown to users)</label><textarea name="announcement" rows="3">${esc(settings.announcement||'')}</textarea><button name="action" value="announcement">Save announcement</button><button name="action" value="clear_announcement">Clear announcement</button><p class="muted">Maintenance mode: ${settings.maintenance?'ON':'OFF'}</p><button class="${settings.maintenance?'danger':''}" name="action" value="${settings.maintenance?'maintenance_off':'maintenance_on'}">${settings.maintenance?'Disable':'Enable'} maintenance mode</button></form></section><section class="card"><h2>Activity & Security Log</h2><div class="scroll"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead><tbody>${logRows || '<tr><td colspan="4">No activity yet.</td></tr>'}</tbody></table></div></section><p class="muted">FAIIZU SERVER · Admin actions are recorded.</p></main><script>
let selectedTask='';
async function openThreadConsole(id){selectedTask=id;await refreshThreadConsole();}
async function refreshThreadConsole(){if(!selectedTask)return;try{const r=await fetch('/pooradmin/task/'+encodeURIComponent(selectedTask)+'/logs');const d=await r.json();if(!r.ok){document.getElementById('consoleMeta').textContent=d.error||'Thread stopped';document.getElementById('liveConsole').textContent='';document.getElementById('lastMessage').textContent='';selectedTask='';return;}document.getElementById('consoleMeta').textContent='User: '+d.username+' | Thread ID: '+d.threadID+' | Status: '+d.lastResult;document.getElementById('liveConsole').textContent=(d.logs||[]).map(x=>new Date(x.at).toLocaleTimeString()+' '+x.message).join('\\n');document.getElementById('lastMessage').textContent='Latest message: '+(d.lastMessage||'Waiting for first message');}catch(e){document.getElementById('consoleMeta').textContent='Console connection error';}}
setInterval(refreshThreadConsole,2000);
</script></body></html>`;
}
app.get(['/pooradmin','/admin'], (req,res) => {
  const current=getUserFromCookie(req.headers.cookie);
  if (!current || current.role !== 'admin') {
    return res.type('html').send(applySharedTheme(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>FAIIZU Admin Login</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#080b13;color:#eef;font-family:Arial;padding:20px}.card{width:min(420px,100%);background:#121a29;border:1px solid #26364f;border-radius:16px;padding:25px}h1{color:#72dcff}input{width:100%;padding:13px;margin:8px 0;background:#080e19;color:white;border:1px solid #34445d;border-radius:8px}button{width:100%;padding:13px;margin-top:10px;border:0;border-radius:8px;background:#167fc1;color:white;font-weight:bold}.muted{color:#9aa9bf;font-size:13px}</style></head><body><div class="card"><h1>FAIIZU ADMIN</h1><p class="muted">Admin access only. Use the credentials configured in your hosting environment.</p>${process.env.ADMIN_USERNAME&&process.env.ADMIN_PASSWORD?'':'<p style="color:#ff9da9">Admin is not configured. Add ADMIN_USERNAME and ADMIN_PASSWORD in Render Environment Variables.</p>'}<form method="post" action="/pooradmin/login"><input name="username" placeholder="Admin username" required><input name="password" type="password" placeholder="Admin password" required><button>ADMIN LOGIN</button></form></div></body></html>`));
  }
  req.admin=current; res.type('html').send(applySharedTheme(adminPage(req)));
});
app.post('/pooradmin/login', (req,res) => {
  const configuredUser=String(process.env.ADMIN_USERNAME||''); const configuredPass=String(process.env.ADMIN_PASSWORD||'');
  const username=String(req.body.username||''); const password=String(req.body.password||'');
  if(!configuredUser || !configuredPass || username!==configuredUser || Buffer.byteLength(password)!==Buffer.byteLength(configuredPass) || !crypto.timingSafeEqual(Buffer.from(password),Buffer.from(configuredPass))) { audit('unknown','admin_login_failed',username); return res.redirect('/pooradmin'); }
  const id=crypto.randomBytes(32).toString('hex'); sessions.set(id,{id:'admin',username:configuredUser,role:'admin'}); res.setHeader('Set-Cookie',`sid=${encodeURIComponent(id+'.'+sign(id))}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${process.env.NODE_ENV==='production'?'; Secure':''}`); audit(configuredUser,'admin_login'); res.redirect('/pooradmin');
});
app.post('/pooradmin/action', requireAdmin, (req,res) => {
  const actor=req.admin.username; const action=String(req.body.action||'');
  if(action==='approve'||action==='reject') { const u=users[String(req.body.username||'')]; if(u){u.approved=action==='approve';u.status=action==='approve'?'approved':'rejected';u.disabled=false;saveUsers();audit(actor,`user_${action}`,u.username);} }
  else if(action==='stop') { const ok=stopTask(String(req.body.taskId||''),null,'Stopped by admin'); audit(actor,'admin_stop_thread',req.body.taskId||''); return res.type('html').send(applySharedTheme(adminPage({admin:req.admin,query:{}},ok?'Thread stopped.':'Thread was not running.'))); }
  if(action==='block'||action==='unblock') { const u=users[String(req.body.username||'')]; if(u){u.disabled=action==='block';saveUsers(); if(action==='block'){for(const t of [...tasks.values()])if(t.userId===u.id)stopTask(t.taskId,null,'Owner account blocked'); if (typeof wss !== 'undefined') wss.clients.forEach(client=>{if(client.userId===u.id)client.close(1008,'Account blocked');});} audit(actor,`user_${action}`,u.username);} }
  else if(action==='delete') { const key=String(req.body.username||''); const u=users[key]; if(u){for(const t of [...tasks.values()])if(t.userId===u.id)stopTask(t.taskId,null,'User account deleted');delete users[key];saveUsers(); if (typeof wss !== 'undefined') wss.clients.forEach(client=>{if(client.userId===u.id)client.close(1008,'Account deleted');}); audit(actor,'user_deleted',key);} }
  else if(action==='announcement'){settings.announcement=String(req.body.announcement||'').slice(0,1000);saveJson(SETTINGS_FILE,settings);broadcastAnnouncement(settings.announcement);audit(actor,'announcement_updated');}
  else if(action==='clear_announcement'){settings.announcement='';saveJson(SETTINGS_FILE,settings);audit(actor,'announcement_cleared');}
  else if(action==='maintenance_on'||action==='maintenance_off'){settings.maintenance=action==='maintenance_on';saveJson(SETTINGS_FILE,settings);audit(actor,action);}
  return res.type('html').send(applySharedTheme(adminPage({admin:req.admin,query:{}},'Action completed.')));
});

const server = app.listen(PORT, () => console.log(`🔥 Server running on port ${PORT}`));

/* ================= WEBSOCKET + KEEP ALIVE ================= */

const wss = new WebSocket.Server({ server, path: '/ws' });

function heartbeat() {
  this.isAlive = true;
}

wss.on('connection', (ws, req) => {
  const user=getUserFromCookie(req.headers.cookie);
  if(!user){ ws.close(1008,'Login required'); return; }
  if (!users[user.username] || users[user.username].disabled || users[user.username].approved !== true) { ws.close(1008,'Account unavailable or pending approval'); return; }
  ws.userId=user.id; ws.username=user.username; ws.isAlive=true; ws.on('pong',heartbeat);
  ws.send(JSON.stringify({type:'account',username:user.username})); sendUserTasks(ws,user.id);
  ws.on('message',(msg)=>{
    let data; try{data=JSON.parse(msg);}catch{return;}
    if(data.type==='start') startTask(ws,data,user);
    if(data.type==='stop_by_id') stopTask(data.taskId,ws,'Stopped by owner',user.id);
    if(data.type==='my_tasks') sendUserTasks(ws,user.id);
    if(data.type==='monitor') {
      const ownTasks=[...tasks.values()].filter(t=>t.userId===user.id).length;
      ws.send(JSON.stringify({type:'monitor_data',uptime:Math.floor((Date.now()-startTime)/1000),activeTasks:ownTasks,totalSent:(userStats.get(user.id)||0)})); sendUserTasks(ws,user.id);
    }
  });
});

const pingInterval = setInterval(() => {
  wss.clients.forEach((ws) => {
    if (!ws.isAlive) return ws.terminate();
    ws.isAlive = false;
    ws.ping();
  });
}, 30000);

process.on('uncaughtException', err => {
  console.log('🛡 Error:', err.message);
});
