
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const PUBLIC_DIR = path.join(__dirname, "public");
const MAX_BODY = 12 * 1024 * 1024;

function uid(prefix="id"){ return prefix + "_" + crypto.randomBytes(8).toString("hex"); }
function now(){ return new Date().toISOString(); }
function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.pbkdf2Sync(String(password), salt, 120000, 32, "sha256").toString("hex");
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  const [salt, hash] = String(stored || "").split(":");
  if (!salt || !hash) return false;
  const test = crypto.pbkdf2Sync(String(password), salt, 120000, 32, "sha256").toString("hex");
  try { return crypto.timingSafeEqual(Buffer.from(hash,"hex"), Buffer.from(test,"hex")); }
  catch { return false; }
}
function safeText(value, max=4000){ return String(value || "").trim().slice(0, max); }

function defaultDb(){
  return {
    users: [
      { id:"user_admin", name:"Главный редактор", group:"Команда клуба", login:"admin", passwordHash:hashPassword("mir2026"), role:"editor", basePoints:120, manualPoints:0, blocked:false, createdAt:now() },
      { id:"user_head", name:"Руководитель клуба", group:"Команда клуба", login:"rukovoditel", passwordHash:hashPassword("club2026"), role:"leader", basePoints:150, manualPoints:0, blocked:false, createdAt:now() },
      { id:"user_mentor", name:"Старший наставник", group:"Команда клуба", login:"nastavnik", passwordHash:hashPassword("route2026"), role:"leader", basePoints:110, manualPoints:0, blocked:false, createdAt:now() }
    ],
    sessions: [],
    posts: [
      {id:uid("post"), title:"Лесная тропа наблюдений", date:"12 апреля 2026", place:"Сосновый бор", children:"6Б класс, 16 человек", level:"Лёгкий маршрут", emoji:"M", photo:"", description:"Учебный маршрут по лесной тропе: участники отмечали природные объекты и соблюдали правила безопасности.", comments:[], createdAt:now(), updatedAt:now()},
      {id:uid("post"), title:"Экскурсия в краеведческий музей", date:"26 апреля 2026", place:"Краеведческий музей", children:"7А класс, 21 человек", level:"Учебная экскурсия", emoji:"M", photo:"", description:"Ребята познакомились с историей родного края и собрали материалы для школьного фотоотчёта.", comments:[], createdAt:now(), updatedAt:now()}
    ],
    ideas: [],
    hikes: [
      {id:uid("hike"), title:"Прогулка в городской лесопарк", date:"18 мая 2026", place:"Лесопарк", status:"open", take:"вода, перекус, удобная обувь", description:"Лёгкий маршрут для знакомства с правилами движения группой.", photo:"", joined:[], createdAt:now(), updatedAt:now()},
      {id:uid("hike"), title:"Экотропа и наблюдения", date:"25 мая 2026", place:"Экологическая тропа", status:"open", take:"блокнот, ручка, вода", description:"Маршрут для наблюдения за природой и подготовки небольшого отчёта.", photo:"", joined:[], createdAt:now(), updatedAt:now()}
    ],
    news: [
      {id:uid("news"), title:"Открыт набор идей", date:"Май 2026", text:"Участники могут предложить новый маршрут через личный кабинет.", createdAt:now()},
      {id:uid("news"), title:"Подготовка к походу", date:"Май 2026", text:"Перед выходом проверьте памятку и список вещей.", createdAt:now()}
    ],
    gallery: [],
    photoSubmissions: [],
    pointLog: [],
    notifications: [],
    schedule: [
      {id:uid("schedule"), day:"Среда", time:"15:00", title:"Встреча клуба и обсуждение маршрутов", place:"Кабинет / место сбора"},
      {id:uid("schedule"), day:"Пятница", time:"15:30", title:"Подготовка к походам и инструктаж", place:"Школьный двор"}
    ],
    team: [
      {id:uid("team"), role:"Руководитель клуба", name:"ФИО руководителя", text:"Планирует мероприятия и отвечает за безопасность."},
      {id:uid("team"), role:"Ответственный за маршрут", name:"Актив клуба", text:"Помогает готовить маршрут."},
      {id:uid("team"), role:"Фотограф клуба", name:"Актив клуба", text:"Собирает фотоотчёты."}
    ],
    parentReviews: [
      {id:uid("review"), author:"Родитель участника", text:"Удобно, что на сайте есть расписание, памятка и правила безопасности."},
      {id:uid("review"), author:"Родитель ученика 6 класса", text:"Ребёнок стал больше интересоваться природой."}
    ],
    articles: [
      {id:uid("article"), title:"Как собрать рюкзак", category:"Подготовка", text:"Берите воду, перекус, удобную обувь, дождевик, телефон и пакет для мусора."},
      {id:uid("article"), title:"Как вести себя в лесу", category:"Безопасность", text:"Не отходите от группы, не трогайте неизвестные растения и сообщайте взрослым, если стало плохо."}
    ]
  };
}
function ensureDb(){
  if(!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR,{recursive:true});
  if(!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify(defaultDb(), null, 2), "utf-8");
}
function readDb(){ ensureDb(); return JSON.parse(fs.readFileSync(DB_FILE, "utf-8")); }
function writeDb(db){ fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf-8"); }

function parseBody(req){
  return new Promise((resolve,reject)=>{
    let body="";
    req.on("data", chunk=>{
      body += chunk;
      if(body.length > MAX_BODY){ reject(new Error("Слишком большой запрос")); req.destroy(); }
    });
    req.on("end", ()=>{
      if(!body) return resolve({});
      try{ resolve(JSON.parse(body)); } catch { reject(new Error("Некорректный JSON")); }
    });
  });
}
function send(res,status,data,type="application/json"){
  const body = type==="application/json" ? JSON.stringify(data) : data;
  res.writeHead(status, {"Content-Type": `${type}; charset=utf-8`, "Cache-Control":"no-store"});
  res.end(body);
}
function sendError(res,status,msg){ send(res,status,{error:msg}); }
function tokenFrom(req, urlObj){
  const h=req.headers.authorization||"";
  if(h.startsWith("Bearer ")) return h.slice(7);
  return urlObj ? (urlObj.searchParams.get("token") || "") : "";
}
function currentUser(req, db, urlObj){
  const token = tokenFrom(req, urlObj);
  const s = db.sessions.find(x=>x.token===token);
  if(!s) return null;
  const u = db.users.find(x=>x.id===s.userId);
  if(!u || u.blocked) return null;
  return u;
}
function isChief(user){ return user && (user.role==="editor" || user.role==="leader"); }
function addNote(db,userId,text,type="info"){ db.notifications.unshift({id:uid("note"), userId, text, type, read:false, createdAt:now()}); }
function notifyChiefs(db,text,type="info"){ db.users.filter(isChief).forEach(u=>addNote(db,u.id,text,type)); }

function stats(user, db){
  const ideas = db.ideas.filter(i=>i.authorId===user.id);
  const publishedIdeas = ideas.filter(i=>i.status==="published");
  const likes = ideas.reduce((s,i)=>s+(i.likes||[]).length,0);
  const comments = db.posts.reduce((s,p)=>s+(p.comments||[]).filter(c=>c.userId===user.id).length,0);
  const joined = db.hikes.filter(h=>(h.joined||[]).some(j=>j.userId===user.id)).length;
  const photos = (db.gallery||[]).filter(g=>g.authorId===user.id).length;
  const awarded = Number(user.manualPoints || 0);
  const base = Number(user.basePoints || 0);
  const points = base + awarded + ideas.length*5 + publishedIdeas.length*10 + likes + comments*2 + joined*7 + photos*4;
  let level="Новичок";
  if(points>=150) level="Легенда клуба";
  else if(points>=100) level="Главный герой маршрутов";
  else if(points>=60) level="Помощник клуба";
  else if(points>=30) level="Юный турист";
  else if(points>=10) level="Активный участник";
  const badges=[];
  if(isChief(user)) badges.push("Доступ к панели");
  if(base) badges.push("Команда клуба");
  if(awarded) badges.push("Получены бонусные баллы");
  if(ideas.length) badges.push("Автор идеи");
  if(publishedIdeas.length) badges.push("Опубликованный маршрут");
  if(joined) badges.push("Участник похода");
  if(photos) badges.push("Фото опубликовано");
  return {points, level, badges, awarded, base};
}
function publicUser(u, db){
  const st = stats(u, db);
  return {id:u.id, name:u.name, group:u.group, login:u.login, role:u.role, blocked:!!u.blocked, points:st.points, level:st.level, badges:st.badges, manualPoints:st.awarded, basePoints:st.base};
}
function state(db,user){
  const publicUsers = db.users.map(u=>publicUser(u,db)).sort((a,b)=>b.points-a.points);
  return {
    me: user ? publicUser(user,db) : null,
    users: isChief(user) ? db.users.map(u=>publicUser(u,db)) : [],
    publicUsers,
    leaderboard: publicUsers.slice(0,10),
    posts: db.posts,
    ideas: db.ideas,
    hikes: db.hikes,
    news: db.news,
    gallery: db.gallery || [],
    photoSubmissions: isChief(user) ? (db.photoSubmissions || []) : [],
    pointLog: isChief(user) ? (db.pointLog || []).slice(0,80) : [],
    schedule: db.schedule,
    team: db.team,
    parentReviews: db.parentReviews,
    articles: db.articles,
    notifications: user ? db.notifications.filter(n=>n.userId===user.id).slice(0,80) : []
  };
}
function mime(file){
  if(file.endsWith(".html")) return "text/html";
  if(file.endsWith(".js")) return "application/javascript";
  if(file.endsWith(".css")) return "text/css";
  return "text/plain";
}
function csvEsc(v){ return `"${String(v??"").replaceAll('"','""')}"`; }

async function api(req,res,urlObj){
  const pathname = decodeURIComponent(urlObj.pathname);
  const db = readDb();
  const user = currentUser(req, db, urlObj);
  const chief = isChief(user);

  if(req.method==="GET" && pathname==="/api/state") return send(res,200,state(db,user));

  if(req.method==="POST" && pathname==="/api/register"){
    const b=await parseBody(req);
    const name=safeText(b.name,80), group=safeText(b.group,50), login=safeText(b.login,40).toLowerCase(), password=safeText(b.password,120);
    if(name.length<2 || login.length<3 || password.length<4) return sendError(res,400,"Заполните имя, логин и пароль.");
    if(db.users.some(u=>u.login===login)) return sendError(res,409,"Логин занят.");
    const u={id:uid("user"), name, group, login, passwordHash:hashPassword(password), role:"user", basePoints:0, manualPoints:0, blocked:false, createdAt:now()};
    db.users.push(u);
    const token=uid("token");
    db.sessions.push({token,userId:u.id,createdAt:now()});
    addNote(db,u.id,"Аккаунт создан. Теперь можно предлагать идеи и записываться на походы.","ok");
    writeDb(db);
    return send(res,200,{token,me:publicUser(u,db)});
  }
  if(req.method==="POST" && pathname==="/api/login"){
    const b=await parseBody(req);
    const login=safeText(b.login,40).toLowerCase(), password=safeText(b.password,120);
    const u=db.users.find(x=>x.login===login);
    if(!u || !verifyPassword(password,u.passwordHash)) return sendError(res,401,"Неверный логин или пароль.");
    if(u.blocked) return sendError(res,403,"Аккаунт заблокирован.");
    const token=uid("token");
    db.sessions.push({token,userId:u.id,createdAt:now()});
    writeDb(db);
    return send(res,200,{token,me:publicUser(u,db)});
  }
  if(req.method==="POST" && pathname==="/api/logout"){
    const token=tokenFrom(req,urlObj); db.sessions=db.sessions.filter(s=>s.token!==token); writeDb(db); return send(res,200,{ok:true});
  }
  if(req.method==="POST" && pathname==="/api/notifications/read"){
    if(!user) return sendError(res,401,"Нужен вход.");
    db.notifications.forEach(n=>{ if(n.userId===user.id) n.read=true; });
    writeDb(db); return send(res,200,{ok:true});
  }

  if(req.method==="POST" && pathname==="/api/posts"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    const b=await parseBody(req);
    const post={id:uid("post"), title:safeText(b.title,160), date:safeText(b.date,80), place:safeText(b.place,120), children:safeText(b.children,120), level:safeText(b.level,80), emoji:safeText(b.emoji,8)||"M", photo:safeText(b.photo,7000000), description:safeText(b.description,4000), comments:[], createdAt:now(), updatedAt:now()};
    if(!post.title || !post.description) return sendError(res,400,"Заполните название и описание.");
    db.posts.unshift(post); writeDb(db); return send(res,200,post);
  }
  const postMatch=pathname.match(/^\/api\/posts\/([^/]+)$/);
  if(postMatch && req.method==="PUT"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    const p=db.posts.find(x=>x.id===postMatch[1]); if(!p) return sendError(res,404,"Пост не найден.");
    const b=await parseBody(req);
    ["title","date","place","children","level","emoji","description"].forEach(k=>{ if(typeof b[k]!=="undefined") p[k]=safeText(b[k], k==="description"?4000:180); });
    if(typeof b.photo!=="undefined" && b.photo) p.photo=safeText(b.photo,7000000);
    p.updatedAt=now(); writeDb(db); return send(res,200,p);
  }
  if(postMatch && req.method==="DELETE"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    db.posts=db.posts.filter(p=>p.id!==postMatch[1]); writeDb(db); return send(res,200,{ok:true});
  }
  const commentMatch=pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
  if(commentMatch && req.method==="POST"){
    if(!user) return sendError(res,401,"Нужен вход.");
    const p=db.posts.find(x=>x.id===commentMatch[1]); if(!p) return sendError(res,404,"Пост не найден.");
    const b=await parseBody(req); const text=safeText(b.text,1000); if(!text) return sendError(res,400,"Комментарий пустой.");
    p.comments.unshift({id:uid("comment"), userId:user.id, author:user.name, text, createdAt:now()});
    writeDb(db); return send(res,200,p);
  }

  if(req.method==="POST" && pathname==="/api/ideas"){
    if(!user) return sendError(res,401,"Нужен вход.");
    const b=await parseBody(req);
    const idea={id:uid("idea"), title:safeText(b.title,160), place:safeText(b.place,120), group:safeText(b.group,80), type:safeText(b.type,40)||"Поход", description:safeText(b.description,3000), photo:safeText(b.photo,7000000), authorId:user.id, authorName:user.name, authorLogin:user.login, status:"waiting", editorComment:"", likes:[], createdAt:now()};
    if(!idea.title || !idea.place || !idea.description) return sendError(res,400,"Заполните название, место и описание.");
    db.ideas.unshift(idea);
    addNote(db,user.id,"Идея отправлена на проверку.","ok");
    notifyChiefs(db,`Новая идея от ${user.name}: «${idea.title}».`);
    writeDb(db); return send(res,200,idea);
  }
  const ideaLike=pathname.match(/^\/api\/ideas\/([^/]+)\/like$/);
  if(ideaLike && req.method==="POST"){
    if(!user) return sendError(res,401,"Нужен вход.");
    const i=db.ideas.find(x=>x.id===ideaLike[1]); if(!i) return sendError(res,404,"Идея не найдена.");
    const k=i.likes.indexOf(user.id); if(k>=0)i.likes.splice(k,1); else i.likes.push(user.id);
    writeDb(db); return send(res,200,i);
  }
  const ideaMod=pathname.match(/^\/api\/ideas\/([^/]+)\/moderate$/);
  if(ideaMod && req.method==="POST"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    const i=db.ideas.find(x=>x.id===ideaMod[1]); if(!i) return sendError(res,404,"Идея не найдена.");
    const b=await parseBody(req); const action=safeText(b.action,30); i.editorComment=safeText(b.editorComment,1000);
    if(action==="publish"){
      i.status="published"; if(!i.editorComment)i.editorComment="Идея одобрена.";
      db.posts.unshift({id:uid("post"), title:i.title, date:"Идея участника", place:i.place, children:i.group, level:i.type, emoji:"M", photo:i.photo||"", description:`${i.description} Автор идеи: ${i.authorName}.`, comments:[], createdAt:now(), updatedAt:now()});
      addNote(db,i.authorId,`Ваша идея «${i.title}» опубликована.`,"ok");
    } else if(action==="reject"){
      i.status="rejected"; if(!i.editorComment)i.editorComment="Идея пока не подходит.";
      addNote(db,i.authorId,`Ваша идея «${i.title}» отклонена.`,"warn");
    } else if(action==="delete"){
      db.ideas=db.ideas.filter(x=>x.id!==i.id);
    }
    writeDb(db); return send(res,200,{ok:true});
  }

  if(req.method==="POST" && pathname==="/api/hikes"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    const b=await parseBody(req);
    const hike={id:uid("hike"), title:safeText(b.title,160), date:safeText(b.date,80), place:safeText(b.place,120), status:safeText(b.status,20)||"open", take:safeText(b.take,500), description:safeText(b.description,3000), photo:safeText(b.photo,7000000), joined:[], createdAt:now(), updatedAt:now()};
    db.hikes.unshift(hike); writeDb(db); return send(res,200,hike);
  }
  const hikeMatch=pathname.match(/^\/api\/hikes\/([^/]+)$/);
  if(hikeMatch && req.method==="PUT"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    const h=db.hikes.find(x=>x.id===hikeMatch[1]); if(!h) return sendError(res,404,"Поход не найден.");
    const old={date:h.date, status:h.status, title:h.title};
    const b=await parseBody(req);
    ["title","date","place","status","take","description"].forEach(k=>{ if(typeof b[k]!=="undefined") h[k]=safeText(b[k], k==="description"?3000:500); });
    if(typeof b.photo!=="undefined" && b.photo) h.photo=safeText(b.photo,7000000);
    h.updatedAt=now();
    if(old.date!==h.date || old.status!==h.status) (h.joined||[]).forEach(j=>addNote(db,j.userId,`Изменения в походе «${old.title}»: проверьте дату или статус.`,"warn"));
    writeDb(db); return send(res,200,h);
  }
  if(hikeMatch && req.method==="DELETE"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    db.hikes=db.hikes.filter(h=>h.id!==hikeMatch[1]); writeDb(db); return send(res,200,{ok:true});
  }
  const hikeJoin=pathname.match(/^\/api\/hikes\/([^/]+)\/join$/);
  if(hikeJoin && req.method==="POST"){
    if(!user) return sendError(res,401,"Нужен вход.");
    const h=db.hikes.find(x=>x.id===hikeJoin[1]); if(!h) return sendError(res,404,"Поход не найден.");
    if(h.status!=="open") return sendError(res,400,"Запись закрыта.");
    const b=await parseBody(req); const f=b.form||{};
    const exists=(h.joined||[]).some(j=>j.userId===user.id);
    if(exists){ h.joined=h.joined.filter(j=>j.userId!==user.id); addNote(db,user.id,`Запись на «${h.title}» отменена.`); }
    else { h.joined.push({userId:user.id, name:user.name, group:user.group, parentPhone:safeText(f.parentPhone,80), health:safeText(f.health,500), experience:safeText(f.experience,500), createdAt:now()}); addNote(db,user.id,`Вы записаны на поход «${h.title}».`,"ok"); notifyChiefs(db,`${user.name} записался/записалась на «${h.title}».`); }
    writeDb(db); return send(res,200,h);
  }
  const csvMatch=pathname.match(/^\/api\/hikes\/([^/]+)\/participants\.csv$/);
  if(csvMatch && req.method==="GET"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    const h=db.hikes.find(x=>x.id===csvMatch[1]); if(!h) return sendError(res,404,"Поход не найден.");
    const rows=[["Имя","Класс/группа","Телефон родителя","Опыт","Здоровье"],...(h.joined||[]).map(j=>[j.name,j.group,j.parentPhone,j.experience,j.health])];
    const csv="\ufeff"+rows.map(r=>r.map(csvEsc).join(";")).join("\n");
    res.writeHead(200,{"Content-Type":"text/csv; charset=utf-8","Content-Disposition":`attachment; filename="participants-${h.id}.csv"`});
    res.end(csv); return;
  }

  if(req.method==="POST" && pathname==="/api/photos"){
    if(!user) return sendError(res,401,"Нужен вход.");
    const b=await parseBody(req);
    const item={id:uid("photo"), title:safeText(b.title,160), caption:safeText(b.caption,1000), photo:safeText(b.photo,7000000), authorId:user.id, authorName:user.name, status:"waiting", createdAt:now()};
    if(!item.title || !item.photo) return sendError(res,400,"Добавьте название и фото.");
    db.photoSubmissions.unshift(item);
    addNote(db,user.id,"Фото отправлено на модерацию.","ok");
    notifyChiefs(db,`Новое фото на модерацию от ${user.name}: «${item.title}».`);
    writeDb(db); return send(res,200,item);
  }
  const photoMod=pathname.match(/^\/api\/photos\/([^/]+)\/moderate$/);
  if(photoMod && req.method==="POST"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    const p=db.photoSubmissions.find(x=>x.id===photoMod[1]); if(!p) return sendError(res,404,"Фото не найдено.");
    const b=await parseBody(req); const action=safeText(b.action,30);
    if(action==="publish"){
      db.gallery.unshift({id:uid("gallery"), title:p.title, caption:p.caption, photo:p.photo, authorId:p.authorId, authorName:p.authorName, createdAt:now()});
      addNote(db,p.authorId,`Ваше фото «${p.title}» опубликовано.`,"ok");
    } else if(action==="reject"){ addNote(db,p.authorId,`Ваше фото «${p.title}» отклонено.`,"warn"); }
    db.photoSubmissions=db.photoSubmissions.filter(x=>x.id!==p.id);
    writeDb(db); return send(res,200,{ok:true});
  }

  const awardMatch=pathname.match(/^\/api\/users\/([^/]+)\/award-points$/);
  if(awardMatch && req.method==="POST"){
    if(!chief) return sendError(res,403,"Баллы могут выдавать только три главных аккаунта.");
    const target=db.users.find(u=>u.id===awardMatch[1]); if(!target) return sendError(res,404,"Пользователь не найден.");
    const b=await parseBody(req);
    const amount=Math.max(-100, Math.min(100, Number(b.amount||0)));
    const reason=safeText(b.reason,300) || "Бонусные баллы от команды клуба";
    if(!amount) return sendError(res,400,"Укажите количество баллов.");
    target.manualPoints = Number(target.manualPoints || 0) + amount;
    db.pointLog.unshift({id:uid("points"), targetId:target.id, targetName:target.name, amount, reason, byId:user.id, byName:user.name, createdAt:now()});
    addNote(db,target.id,`${user.name} начислил(а) вам ${amount} баллов. Причина: ${reason}`,"ok");
    writeDb(db); return send(res,200,publicUser(target,db));
  }

  const blockMatch=pathname.match(/^\/api\/users\/([^/]+)\/toggle-block$/);
  if(blockMatch && req.method==="POST"){
    if(!chief) return sendError(res,403,"Нужны права редактора.");
    const target=db.users.find(u=>u.id===blockMatch[1]); if(!target) return sendError(res,404,"Пользователь не найден.");
    if(isChief(target)) return sendError(res,400,"Главные аккаунты нельзя заблокировать.");
    target.blocked=!target.blocked;
    if(target.blocked) db.sessions=db.sessions.filter(s=>s.userId!==target.id);
    writeDb(db); return send(res,200,publicUser(target,db));
  }

  return sendError(res,404,"API route not found");
}

function serve(req,res,pathname){
  const filePath = pathname==="/" ? path.join(PUBLIC_DIR,"index.html") : path.join(PUBLIC_DIR,pathname);
  const normalized = path.normalize(filePath);
  if(!normalized.startsWith(PUBLIC_DIR)) return sendError(res,403,"Forbidden");
  fs.readFile(normalized,(err,data)=>{ if(err) return sendError(res,404,"Not found"); send(res,200,data,mime(normalized)); });
}

ensureDb();
http.createServer(async (req,res)=>{
  try{
    const urlObj=new URL(req.url, `http://${req.headers.host}`);
    const pathname=decodeURIComponent(urlObj.pathname);
    if(pathname.startsWith("/api/")) return await api(req,res,urlObj);
    serve(req,res,pathname);
  }catch(err){ sendError(res,500,err.message||"Server error"); }
}).listen(PORT,()=>console.log(`Мир вокруг нас: http://localhost:${PORT}`));
