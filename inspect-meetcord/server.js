const express=require('express');
const http=require('http');
const {Server}=require('socket.io');
const Database=require('better-sqlite3');
const helmet=require('helmet');
const rateLimit=require('express-rate-limit');
const crypto=require('crypto');
const path=require('path');

const app=express(),server=http.createServer(app),io=new Server(server,{maxHttpBufferSize:1e6});
const db=new Database(process.env.DB_PATH||'meetcord.sqlite');
const PORT=process.env.PORT||3000;
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE,email TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS servers(id TEXT PRIMARY KEY,name TEXT NOT NULL,owner_id INTEGER NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS memberships(server_id TEXT,user_id INTEGER,role TEXT NOT NULL DEFAULT 'member',PRIMARY KEY(server_id,user_id));
CREATE TABLE IF NOT EXISTS categories(id TEXT PRIMARY KEY,server_id TEXT NOT NULL,name TEXT NOT NULL,position INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS channels(id TEXT PRIMARY KEY,server_id TEXT NOT NULL,category_id TEXT,name TEXT NOT NULL,type TEXT NOT NULL DEFAULT 'text',position INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT,channel_id TEXT NOT NULL,user_id INTEGER NOT NULL,content TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS invites(token TEXT PRIMARY KEY,server_id TEXT NOT NULL,created_by INTEGER NOT NULL,uses INTEGER DEFAULT 0,max_uses INTEGER,expires_at INTEGER);
CREATE TABLE IF NOT EXISTS polls(id TEXT PRIMARY KEY,channel_id TEXT NOT NULL,creator_id INTEGER NOT NULL,question TEXT NOT NULL,options TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS votes(poll_id TEXT NOT NULL,user_id INTEGER NOT NULL,option_index INTEGER NOT NULL,PRIMARY KEY(poll_id,user_id));
`);
const q=(sql,...args)=>db.prepare(sql).get(...args),all=(sql,...args)=>db.prepare(sql).all(...args),run=(sql,...args)=>db.prepare(sql).run(...args);
const uid=()=>crypto.randomUUID();
const clean=(s,n=80)=>String(s||'').trim().slice(0,n);
function ensureGuest(rawId,rawName){
 const guestId=clean(rawId,80); if(!/^[a-zA-Z0-9-]{8,80}$/.test(guestId)) throw new Error('شناسه مهمان معتبر نیست.');
 const email=`guest-${guestId}@meetcord.local`; let u=q('SELECT id,username FROM users WHERE email=?',email); if(u)return u;
 let decodedName=''; try{decodedName=decodeURIComponent(String(rawName||''))}catch{}
 let base=clean(decodedName,24).replace(/[^\p{L}\p{N}_ -]/gu,'').trim()||'مهمان'; base=base.slice(0,24);
 let username=base, n=1; while(q('SELECT id FROM users WHERE username=?',username)){const suffix='_'+(++n);username=base.slice(0,24-suffix.length)+suffix;}
 const r=run('INSERT INTO users(username,email,password_hash) VALUES(?,?,?)',username,email,'guest-no-password');
 return {id:r.lastInsertRowid,username};
}
function auth(req,res,next){try{req.user=ensureGuest(req.headers['x-guest-id'],req.headers['x-guest-name']);next()}catch(e){return res.status(400).json({error:e.message||'شناسه مهمان معتبر نیست.'})}}
function member(serverId,userId){return q('SELECT role FROM memberships WHERE server_id=? AND user_id=?',serverId,userId)}
function requireMember(req,res,next){const m=member(req.params.serverId,req.user.id);if(!m)return res.status(403).json({error:'عضو این سرور نیستی.'});req.membership=m;next()}
function canManage(role){return ['owner','admin'].includes(role)}
function canModerate(role){return ['owner','admin','moderator'].includes(role)}
function emitServer(serverId,event,data){io.to('server:'+serverId).emit(event,data)}
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'100kb'}));
app.use('/api',rateLimit({windowMs:60_000,limit:180,standardHeaders:true,legacyHeaders:false}));
app.use(express.static(path.join(__dirname,'public')));
app.get('/api/health',(req,res)=>res.json({ok:true,service:'Meetcord'}));

app.get('/api/me',auth,(req,res)=>res.json({user:{id:req.user.id,username:req.user.username}}));
app.get('/api/servers',auth,(req,res)=>res.json({servers:all('SELECT s.*,m.role FROM servers s JOIN memberships m ON m.server_id=s.id WHERE m.user_id=? ORDER BY s.created_at DESC',req.user.id)}));
app.post('/api/servers',auth,(req,res)=>{
 const name=clean(req.body.name,50);if(name.length<2)return res.status(400).json({error:'نام سرور حداقل ۲ حرف باشد.'});
 const id=uid();const tx=db.transaction(()=>{run('INSERT INTO servers(id,name,owner_id) VALUES(?,?,?)',id,name,req.user.id);run("INSERT INTO memberships(server_id,user_id,role) VALUES(?,?,'owner')",id,req.user.id);const cat=uid();run('INSERT INTO categories(id,server_id,name,position) VALUES(?,?,?,0)',cat,id,'📢 اطلاعات سرور');run("INSERT INTO channels(id,server_id,category_id,name,type) VALUES(?,?,?,'عمومی','text')",uid(),id,cat);});tx();
 res.json({server:q('SELECT * FROM servers WHERE id=?',id)});
});
app.get('/api/servers/:serverId',auth,requireMember,(req,res)=>{
 const s=q('SELECT * FROM servers WHERE id=?',req.params.serverId);
 const categories=all('SELECT * FROM categories WHERE server_id=? ORDER BY position,id',s.id).map(c=>({...c,channels:all('SELECT * FROM channels WHERE category_id=? ORDER BY position,id',c.id)}));
 const members=all('SELECT u.id,u.username,m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.server_id=? ORDER BY CASE m.role WHEN "owner" THEN 0 WHEN "admin" THEN 1 ELSE 2 END,u.username',s.id);
 res.json({server:s,role:req.membership.role,categories,members});
});
app.post('/api/servers/:serverId/invites',auth,requireMember,(req,res)=>{
 const token=crypto.randomBytes(18).toString('hex'),max= Math.max(1,Math.min(1000,Number(req.body.maxUses)||50)),hours=Math.max(1,Math.min(720,Number(req.body.hours)||168)),expires=Date.now()+hours*3600000;
 run('INSERT INTO invites(token,server_id,created_by,max_uses,expires_at) VALUES(?,?,?,?,?)',token,req.params.serverId,req.user.id,max,expires);
 res.json({url:`${req.protocol}://${req.get('host')}/?invite=${token}`,token,expiresAt:expires});
});
app.post('/api/invites/:token/join',auth,(req,res)=>{
 const inv=q('SELECT * FROM invites WHERE token=?',req.params.token);
 if(!inv||inv.expires_at<Date.now()||(inv.max_uses!==null&&inv.uses>=inv.max_uses))return res.status(404).json({error:'دعوت‌نامه نامعتبر یا منقضی شده است.'});
 run('INSERT OR IGNORE INTO memberships(server_id,user_id,role) VALUES(?,?,?)',inv.server_id,req.user.id,'member');run('UPDATE invites SET uses=uses+1 WHERE token=?',inv.token);
 res.json({serverId:inv.server_id});
});
app.post('/api/servers/:serverId/categories',auth,requireMember,(req,res)=>{
 if(!canManage(req.membership.role))return res.status(403).json({error:'فقط مالک یا مدیر می‌تواند دسته بسازد.'});
 const name=clean(req.body.name,50);if(!name)return res.status(400).json({error:'نام دسته لازم است.'});
 const id=uid();run('INSERT INTO categories(id,server_id,name,position) VALUES(?,?,?,?)',id,req.params.serverId,name,Date.now());res.json({category:q('SELECT * FROM categories WHERE id=?',id)});
});
app.post('/api/servers/:serverId/channels',auth,requireMember,(req,res)=>{
 if(!canManage(req.membership.role))return res.status(403).json({error:'اجازه ساخت کانال نداری.'});
 const {categoryId}=req.body,name=clean(req.body.name,50),type=['text','voice'].includes(req.body.type)?req.body.type:'text';
 if(!name||!q('SELECT id FROM categories WHERE id=? AND server_id=?',categoryId,req.params.serverId))return res.status(400).json({error:'دسته یا نام کانال معتبر نیست.'});
 const id=uid();run('INSERT INTO channels(id,server_id,category_id,name,type,position) VALUES(?,?,?,?,?,?)',id,req.params.serverId,categoryId,name,type,Date.now());res.json({channel:q('SELECT * FROM channels WHERE id=?',id)});
});
app.patch('/api/servers/:serverId/members/:userId/role',auth,requireMember,(req,res)=>{
 if(!canManage(req.membership.role))return res.status(403).json({error:'فقط مالک یا مدیر می‌تواند نقش بدهد.'});
 const target=member(req.params.serverId,Number(req.params.userId));if(!target)return res.status(404).json({error:'عضو پیدا نشد.'});
 if(target.role==='owner'||Number(req.params.userId)===q('SELECT owner_id FROM servers WHERE id=?',req.params.serverId).owner_id)return res.status(400).json({error:'نقش مالک قابل تغییر نیست.'});
 const role=['admin','moderator','member'].includes(req.body.role)?req.body.role:'member';
 if(req.membership.role==='admin'&&role==='admin')return res.status(403).json({error:'مدیر نمی‌تواند مدیر دیگری تعیین کند.'});
 run('UPDATE memberships SET role=? WHERE server_id=? AND user_id=?',role,req.params.serverId,Number(req.params.userId));
 emitServer(req.params.serverId,'server-updated',{});res.json({ok:true});
});
app.delete('/api/servers/:serverId/members/:userId',auth,requireMember,(req,res)=>{
 if(!canModerate(req.membership.role))return res.status(403).json({error:'اجازه اخراج نداری.'});
 const target=member(req.params.serverId,Number(req.params.userId));if(!target||target.role==='owner')return res.status(400).json({error:'این عضو قابل حذف نیست.'});
 if(req.membership.role==='moderator'&&target.role!=='member')return res.status(403).json({error:'ناظر فقط می‌تواند عضو عادی را حذف کند.'});
 run('DELETE FROM memberships WHERE server_id=? AND user_id=?',req.params.serverId,Number(req.params.userId));
 emitServer(req.params.serverId,'server-updated',{});res.json({ok:true});
});
app.get('/api/channels/:channelId/messages',auth,(req,res)=>{
 const ch=q('SELECT * FROM channels WHERE id=?',req.params.channelId);if(!ch||!member(ch.server_id,req.user.id))return res.status(403).json({error:'دسترسی نداری.'});
 res.json({messages:all('SELECT m.id,m.content,m.created_at,u.username,u.id user_id FROM messages m JOIN users u ON u.id=m.user_id WHERE m.channel_id=? ORDER BY m.id DESC LIMIT 100',ch.id).reverse()});
});
app.post('/api/channels/:channelId/polls',auth,(req,res)=>{
 const ch=q('SELECT * FROM channels WHERE id=?',req.params.channelId);if(!ch||ch.type!=='text'||!member(ch.server_id,req.user.id))return res.status(403).json({error:'دسترسی نداری.'});
 const question=clean(req.body.question,180),options=(req.body.options||[]).map(x=>clean(x,80)).filter(Boolean).slice(0,8);
 if(!question||options.length<2)return res.status(400).json({error:'سؤال و حداقل دو گزینه لازم است.'});
 const id=uid();run('INSERT INTO polls(id,channel_id,creator_id,question,options) VALUES(?,?,?,?,?)',id,ch.id,req.user.id,question,JSON.stringify(options));
 const poll={id,channelId:ch.id,question,options,counts:options.map(()=>0),voted:false};io.to('channel:'+ch.id).emit('new-poll',poll);res.json({poll});
});
app.post('/api/polls/:pollId/vote',auth,(req,res)=>{
 const p=q('SELECT p.*,c.server_id FROM polls p JOIN channels c ON c.id=p.channel_id WHERE p.id=?',req.params.pollId);
 if(!p||!member(p.server_id,req.user.id))return res.status(404).json({error:'نظرسنجی پیدا نشد.'});
 const opts=JSON.parse(p.options),i=Number(req.body.optionIndex);if(!Number.isInteger(i)||i<0||i>=opts.length)return res.status(400).json({error:'گزینه معتبر نیست.'});
 run('INSERT INTO votes(poll_id,user_id,option_index) VALUES(?,?,?) ON CONFLICT(poll_id,user_id) DO UPDATE SET option_index=excluded.option_index',p.id,req.user.id,i);
 const counts=opts.map((_,j)=>q('SELECT COUNT(*) n FROM votes WHERE poll_id=? AND option_index=?',p.id,j).n);
 const payload={id:p.id,counts};io.to('channel:'+p.channel_id).emit('poll-results',payload);res.json(payload);
});

const online=new Map();
const challenges=new Map();
const quizBank=[
 {q:'کدام سیاره به سیاره سرخ معروف است؟',o:['مریخ','زهره','مشتری','عطارد'],a:0},
 {q:'بزرگ‌ترین اقیانوس زمین کدام است؟',o:['اطلس','هند','آرام','منجمد شمالی'],a:2},
 {q:'در ماینکرفت برای ساخت مشعل به چه چیزی نیاز داریم؟',o:['چوب و زغال','آهن و آب','خاک و سنگ','شیشه و الماس'],a:0},
 {q:'کدام حیوان سریع‌ترین جانور خشکی است؟',o:['شیر','یوزپلنگ','اسب','گرگ'],a:1},
 {q:'پایتخت ژاپن کدام شهر است؟',o:['سئول','پکن','توکیو','بانکوک'],a:2},
 {q:'کدام گاز را گیاهان در فتوسنتز جذب می‌کنند؟',o:['اکسیژن','دی‌اکسید کربن','هیدروژن','نیتروژن'],a:1},
 {q:'عدد بعدی در الگو 2، 4، 8، 16 چیست؟',o:['18','24','30','32'],a:3}
];
function publicChallenge(c){return {id:c.id,serverId:c.serverId,game:c.game,title:c.title,hostName:c.hostName,hostId:c.hostId,status:c.status,players:[...c.players.values()].map(x=>({userId:x.userId,username:x.username,score:x.score})),questionIndex:c.questionIndex,total:c.questions.length};}
function broadcastChallenge(c){emitServer(c.serverId,'challenge-updated',publicChallenge(c));}

io.use((socket,next)=>{try{socket.user=ensureGuest(socket.handshake.auth.guestId,socket.handshake.auth.guestName);next()}catch{next(new Error('guest identity required'))}});
io.on('connection',socket=>{
 socket.on('join-server',serverId=>{if(!member(serverId,socket.user.id))return;socket.join('server:'+serverId);if(!online.has(serverId))online.set(serverId,new Map());online.get(serverId).set(socket.id,{userId:socket.user.id,username:socket.user.username});emitServer(serverId,'online-users',[...online.get(serverId).values()]);});
 socket.on('join-channel',channelId=>{const ch=q('SELECT * FROM channels WHERE id=?',channelId);if(!ch||!member(ch.server_id,socket.user.id))return;for(const r of socket.rooms)if(r.startsWith('channel:'))socket.leave(r);socket.join('channel:'+channelId);});
 socket.on('chat-message',({channelId,content})=>{const ch=q('SELECT * FROM channels WHERE id=?',channelId);content=clean(content,2000);if(!ch||ch.type!=='text'||!member(ch.server_id,socket.user.id)||!content)return;
 const r=run('INSERT INTO messages(channel_id,user_id,content) VALUES(?,?,?)',channelId,socket.user.id,content);
 const msg=q('SELECT m.id,m.content,m.created_at,u.username,u.id user_id FROM messages m JOIN users u ON u.id=m.user_id WHERE m.id=?',r.lastInsertRowid);
 io.to('channel:'+channelId).emit('chat-message',msg);
 });
 // WebRTC signaling: relay offers/answers/ICE only between members of the same server room.
 socket.on('rtc-signal',({serverId,to,signal})=>{if(!member(serverId,socket.user.id)||!member(serverId,Number(to)))return;const target=[...io.sockets.sockets.values()].find(s=>s.user?.id===Number(to)&&s.rooms.has('server:'+serverId));if(target)target.emit('rtc-signal',{from:socket.user.id,username:socket.user.username,signal});});
 socket.on('list-challenges',serverId=>{if(!member(serverId,socket.user.id))return;socket.emit('challenge-list',[...challenges.values()].filter(c=>c.serverId===serverId).map(publicChallenge));});
 socket.on('create-challenge',({serverId,game})=>{if(!member(serverId,socket.user.id))return;const id=crypto.randomBytes(6).toString('hex');const c={id,serverId,game:'quiz',title:'مسابقه اطلاعات عمومی',hostId:socket.user.id,hostName:socket.user.username,status:'lobby',players:new Map(),questions:[...quizBank].sort(()=>Math.random()-.5).slice(0,5),questionIndex:-1,answered:new Set()};c.players.set(socket.user.id,{userId:socket.user.id,username:socket.user.username,score:0});challenges.set(id,c);socket.join('challenge:'+id);broadcastChallenge(c);emitServer(serverId,'challenge-created',publicChallenge(c));});
 socket.on('join-challenge',challengeId=>{const c=challenges.get(String(challengeId));if(!c||!member(c.serverId,socket.user.id)||c.status!=='lobby')return; c.players.set(socket.user.id,{userId:socket.user.id,username:socket.user.username,score:c.players.get(socket.user.id)?.score||0});socket.join('challenge:'+c.id);broadcastChallenge(c);socket.emit('challenge-joined',publicChallenge(c));});
 socket.on('start-challenge',challengeId=>{const c=challenges.get(String(challengeId));if(!c||c.hostId!==socket.user.id||c.status!=='lobby'||c.players.size<1)return;c.status='playing';c.questionIndex=0;c.answered.clear();io.to('challenge:'+c.id).emit('challenge-question',{challenge:publicChallenge(c),question:c.questions[0].q,options:c.questions[0].o});broadcastChallenge(c);});
 socket.on('answer-challenge',({challengeId,answer})=>{const c=challenges.get(String(challengeId));if(!c||c.status!=='playing'||!c.players.has(socket.user.id)||c.answered.has(socket.user.id))return;const a=Number(answer);if(!Number.isInteger(a)||a<0||a>3)return;c.answered.add(socket.user.id);const correct=a===c.questions[c.questionIndex].a;if(correct)c.players.get(socket.user.id).score+=1;io.to('challenge:'+c.id).emit('challenge-answer-update',{answered:c.answered.size,total:c.players.size});if(c.answered.size===c.players.size){io.to('challenge:'+c.id).emit('challenge-round-result',{correctIndex:c.questions[c.questionIndex].a,scores:[...c.players.values()].map(x=>({username:x.username,score:x.score}))});}broadcastChallenge(c);});
 socket.on('next-challenge-question',challengeId=>{const c=challenges.get(String(challengeId));if(!c||c.hostId!==socket.user.id||c.status!=='playing'||c.answered.size<c.players.size)return;c.questionIndex++;c.answered.clear();if(c.questionIndex>=c.questions.length){c.status='finished';io.to('challenge:'+c.id).emit('challenge-finished',{scores:[...c.players.values()].sort((a,b)=>b.score-a.score)});broadcastChallenge(c);return;}io.to('challenge:'+c.id).emit('challenge-question',{challenge:publicChallenge(c),question:c.questions[c.questionIndex].q,options:c.questions[c.questionIndex].o});broadcastChallenge(c);});
 socket.on('disconnect',()=>{for(const [sid,map] of online){map.delete(socket.id);emitServer(sid,'online-users',[...map.values()]);if(!map.size)online.delete(sid)}});
});
server.listen(PORT,'0.0.0.0',()=>console.log(`Meetcord running on http://localhost:${PORT}`));
server.on('error',err=>{console.error('Meetcord server startup error:',err);process.exit(1)});
