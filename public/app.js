import {wizardController, statusLabel, importBox} from './wizard.js';
import {normalizeNodeModel} from './client-model.js';
import {trafficAmount, contactState, localHealth} from './ui-format.js';
import {trafficView} from './traffic-view.js';
const $ = selector => document.querySelector(selector);
const dialog = $('#dialog');
const form = $('#form');
const fields = $('#fields');
const list = $('#list');
const actions = $('#actions');
const message = $('#message');
const formMessage = $('#form-message');
let state;
let page = 'users';
let search = '', onlyActive = false, summaryOpen = false, userDetail = null, detailTab = 'access', menuOpen;
let refreshVersion = 0;
let routeCatalog;
const date = new Intl.DateTimeFormat('ru', { dateStyle: 'medium', timeStyle: 'short' });
const pages = {
  users: ['Пользователи', 'Доступ к узлам Xray и ссылки для клиентов.', 'Добавить пользователя'],
  nodes: ['Серверы', 'Узлы Xray, транспорты и состояние агентов.', 'Подключить VPS'],
  routes: ['Маршруты', 'Исключения из VPN и выборочный VPN.', 'Добавить набор'],
  archive: ['Архив', 'Обезличенные пользователи и выведенные серверы.', ''],
  audit: ['Журнал', 'Последние изменения пользователей, ссылок и серверов.', ''],
};
const errors = {
  stale_version: 'Запись уже изменилась. Закрой форму и открой её снова.',
  invalid_enrollment: 'Проверь поля подключения. Секреты и неподдерживаемые параметры не принимаются.',
  enrollment_not_ready: 'Данные изменились или проверка устарела. Дождись агента и перепроверь параметры.',
  enrollment_closed: 'Заявка уже завершена или истекла. Создай новое приглашение.',
  enrollment_missing: 'Заявка не найдена или удалена по сроку хранения.',
  local_mismatch: 'Выбранный inbound не соответствует транспорту, ключу, SNI или flow профиля.',
  profile_mismatch: 'Клиентские JSON должны описывать одно и то же подключение.',
  invalid_template: 'Проверь JSON-шаблоны и маркер {{UUID}}. Нужен один клиентский выход VLESS.',
  invalid_transport: 'Параметры JSON не соответствуют выбранному транспорту.',
  mismatched_flow: 'Значение flow должно совпадать в обоих шаблонах.',
  node_exists: 'Сервер с таким именем уже есть.',
  node_missing: 'Сервер не найден.',
  old_endpoint_unverified:'Перед изменением проверьте работоспособность ранее выданного прямого VLESS и подтвердите сохранение прежнего входа.',
  node_agent_config_locked: 'Тег inbound и flow должны совпадать с действующими настройками агента. Для их изменения настрой новый сервер.',
  service_unavailable: 'Сервис временно недоступен.',
  invalid_nodes: 'Выбранный набор серверов недоступен.',
  invalid_input: 'Проверь обязательные поля.',
  invalid_expiry: 'Проверь срок действия.',
  login_required: 'Для продолжения войди в панель.',
  admin_forbidden: 'Этому аккаунту доступ к панели закрыт.',
  body_too_large: 'Размер запроса слишком большой.',
  invalid_route_domain: 'В списке доменов есть неверный адрес. Вводи домены без протокола и пути.',
  invalid_route_ip: 'Проверь IPv4, IPv6 и длину маски CIDR.',
  invalid_route_list: 'Проверь размер и формат списка маршрутов.',
  unknown_geodata_category: 'Такой категории нет в выбранных базах GeoData.',
  invalid_route_set: 'Выбери набор маршрутов из списка.',
  empty_route_set: 'Добавь хотя бы один домен, сеть или категорию.',
  route_set_missing: 'Набор маршрутов больше недоступен. Обнови список.',
  route_set_name_exists: 'Набор с таким названием уже есть.',
  route_set_in_use: 'Сначала сними этот набор у всех пользователей.',
  routing_conflict: 'Один из шаблонов Xray уже содержит собственную маршрутизацию. Проверь шаблоны выбранных серверов.',
  happ_native_use_json: 'В этом шаблоне есть параметры, для которых нужна ссылка Happ JSON.',
};

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function button(label, fn, className) {
  const element = node('button', label, className);
  element.type = 'button';
  element.addEventListener('click', fn);
  return element;
}

function inform(target, text) {
  target.hidden = !text;
  target.textContent = text;
}

async function api(path, method = 'GET', body) {
  const options = { method, cache: 'no-store' };
  if (body !== undefined) {
    options.headers = { 'Content-Type': 'application/json' };
    options.body = JSON.stringify(body);
  }
  const response = await fetch('/api/v1/admin/' + path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(errors[data.error] ?? 'Не удалось выполнить запрос.');
  return data;
}

async function refresh(quiet = false) {
  const version = ++refreshVersion;
  try {
    const next = await api('state');
    if (version !== refreshVersion) return;
    state = next;
    inform(message, '');
    if (!quiet || (!dialog.open && (!userDetail||detailTab==='access') && !menuOpen && page!=='archive' && !list.contains(document.activeElement))) render();
  } catch (error) {
    if (version === refreshVersion) inform(message, error.message);
  }
}

function time(value) { return value == null ? '—' : date.format(value); }

function active(user) { return user.lifecycle !== 'deleting' && user.enabled && (user.expires_at === null || user.expires_at > Date.now()); }

function metric(label, count) {
  const box = node('div', undefined, 'metric');
  box.append(node('span', label), node('strong', count));
  return box;
}

function table(columns, rows, empty) {
  if (rows.length === 0) return node('p', empty, 'empty');
  const element = node('table');
  const head = element.createTHead().insertRow();
  for (const column of columns) {
    const cell = node('th', column);
    cell.scope = 'col';
    head.append(cell);
  }
  const body = element.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values) {
      const cell = row.insertCell();
      if (value instanceof HTMLElement) cell.append(value);
      else cell.textContent = value;
    }
  }
  return element;
}

function status(assignment, user) {
  const wanted = assignment.selected && active(user) && assignment.revocation!=='pending' && assignment.revocation!=='confirmed' && assignment.revocation!=='error';
  const current = assignment.reported_version === assignment.desired_version && assignment.reported;
  if (current === 'error') return ['Ошибка', 'error'];
  if (wanted && current === 'ready') return ['Доступ выдан', 'ready'];
  if (!wanted && current === 'removed') return ['Отключён', ''];
  return wanted ? ['Ожидает', 'pending'] : ['Отключение ожидается', 'pending'];
}

function compact(value, className='') {
  const full=String(value??'—'),e=node('button',full,'truncate '+className);
  e.type='button';e.title=full;e.setAttribute('aria-label',full);
  e.onclick=()=>{open('Полный текст');fields.append(node('p',full,'full-text'));};return e;
}
function rowMenu(label,entries){
  const host=node('div',undefined,'actions-menu'),trigger=button('⋯',()=>toggle(),'menu-trigger');
  trigger.setAttribute('aria-label','Действия · '+label);trigger.setAttribute('aria-expanded','false');
  const box=node('div',undefined,'menu-pop');box.hidden=true;
  const close=()=>{box.hidden=true;trigger.setAttribute('aria-expanded','false');if(menuOpen?.host===host)menuOpen=null;};
  function toggle(){if(!box.hidden){close();return;}menuOpen?.close();box.hidden=false;trigger.setAttribute('aria-expanded','true');menuOpen={host,close};box.firstElementChild?.focus();}
  for(const [text,fn,disabled] of entries){const item=button(text,()=>{close();fn();});item.disabled=!!disabled;box.append(item);}
  host.append(trigger,box);host.addEventListener('keydown',e=>{if(e.key==='Escape'){e.preventDefault();close();trigger.focus();}});
  return host;
}
document.addEventListener('pointerdown',e=>{if(menuOpen&&!menuOpen.host.contains(e.target))menuOpen.close();});
function userActions(user){
 const deleting=user.lifecycle==='deleting';
 return [
 ['Открыть карточку',()=>openUser(user)],
 ['Изменить',()=>userDialog(user),deleting],
 ['Подписка',()=>linkDialog(user),deleting],
 ['Прямые ссылки',()=>linkDialog(user,true),deleting],
 ['Деактивировать',()=>lifecycleUser(user,false),!active(user)||deleting],
 ['Удалить пользователя',()=>lifecycleUser(user,true),deleting]
 ];
}
function lifecycleUser(user,remove){
 const name=remove?'Удалить пользователя':'Деактивировать';
 open(name+' · '+user.name);fields.append(node('p',remove?'Подписки перестанут работать сразу. На всех VPS будет запрошен отзыв доступа. После подтверждения имя и данные доступа будут удалены; история трафика останется в архиве.':'Ссылки перестанут выдавать данные сразу. Отзыв UUID подтверждается агентом на каждом VPS.'));
 submit(name,async()=>{await api('users/'+user.id+(remove?'':'/deactivate'),remove?'DELETE':'POST',{version:user.version});dialog.close();await refresh();});
}
function assignmentLabel(user,items){
 const ready=items.filter(a=>status(a,user)[0]==='Доступ выдан').length, wanted=items.filter(a=>a.selected&&active(user)).length;
 const pending=items.filter(a=>status(a,user)[0]==='Отключение ожидается').length;
 const errors=items.filter(a=>status(a,user)[1]==='error').length;
 return [wanted?ready+' из '+wanted+' VPS готовы':(items.length?'Нет активных назначений':'Не назначены'),pending?'Отзыв: '+pending:'',errors?'Ошибки: '+errors:''].filter(Boolean).join(' · ');
}
function userTable(){
 const rows=state.users.filter(u=>(!onlyActive||active(u))&&u.name.toLocaleLowerCase().includes(search.toLocaleLowerCase())).map(user=>{
  const flag=user.lifecycle==='deleting'?'Удаление ожидается':active(user)?'Активен':user.enabled?'Срок истёк':'Заблокирован';
  const name=button(user.name,()=>openUser(user),'record-name truncate');name.title=user.name;
  const routes=state.routeSets.find(set=>set.id===user.route_set_id)?.name??'Без маршрутов';
  const traffic=user.traffic_30d??{};const accesses=state.assignments.filter(a=>a.user_id===user.id);
  const badge=node('span',flag,'badge '+(active(user)?'ready':user.lifecycle==='deleting'?'pending':''));
  return [name,badge,compact(assignmentLabel(user,accesses)),compact(routes),time(user.expires_at),node('span',trafficAmount(traffic.upload,traffic.status),'traffic-cell'),node('span',trafficAmount(traffic.download,traffic.status),'traffic-cell'),rowMenu(user.name,userActions(user))];
 });
 const t=table(['Пользователь','Статус','Доступ к VPS','Маршруты','Действует до','Upload · 30 дн.','Download · 30 дн.',''],rows,search||onlyActive?'Совпадений нет.':'Пользователей пока нет.');t.classList.add('user-table','responsive-table');return t;
}
function openUser(user,tab='access'){
 const target='#user/'+user.id+(tab==='traffic'?'/traffic':'');if(location.hash===target){userDetail=user.id;detailTab=tab;render();}else location.hash=target;
}
function renderUserDetail(){
 const user=state.users.find(u=>u.id===userDetail);if(!user){userDetail=null;location.hash='users';render();return;}
 list.append(button('Назад к пользователям',()=>{location.hash='users';},'quiet'));
 const head=node('header',undefined,'detail-head');head.append(node('h2',user.name),rowMenu(user.name,userActions(user)));list.append(head);
 const tabs=node('div',undefined,'tabs');for(const [id,title] of [['access','Доступ'],['traffic','Трафик']]){const b=button(title,()=>openUser(user,id),detailTab===id?'primary':'');b.setAttribute('aria-pressed',String(detailTab===id));tabs.append(b);}list.append(tabs);
 const body=node('div',undefined,'detail-body');list.append(body);
 if(detailTab==='traffic'){trafficView(body,api,user);return;}
 body.append(node('p',active(user)?'Доступ включён':user.lifecycle==='deleting'?'Удаление ожидается':'Подписка неактивна'));
 const details=node('dl',undefined,'detail-facts');for(const [k,v] of [['Срок',user.expires_at==null?'Без ограничения':time(user.expires_at)],['Маршруты',state.routeSets.find(set=>set.id===user.route_set_id)?.name??'Без маршрутов'],['Upload · 30 дней',trafficAmount(user.traffic_30d?.upload,user.traffic_30d?.status)],['Download · 30 дней',trafficAmount(user.traffic_30d?.download,user.traffic_30d?.status)],['Данные до',user.traffic_30d?.as_of?time(user.traffic_30d.as_of):'Нет данных']])details.append(node('dt',k),node('dd',v));body.append(details);
 const rows=state.assignments.filter(a=>a.user_id===user.id).map(a=>{const [label,cl]=status(a,user);return [state.nodes.find(n=>n.id===a.node_id)?.label??a.node_id,node('span',label,'badge '+cl)];});
 body.append(table(['VPS','Доступ'],rows,'Нет назначений.'));
}
function nodeLife(server,reconnect){
 const title=reconnect?'Переподключить агента':'Вывести из эксплуатации';
 open(title+' · '+server.label);fields.append(node('p',reconnect?'Только для того же физического VPS: ID, назначения и история сохранятся. Прежний ключ перестанет приниматься, но старый агент может продолжать обслуживать локальный кэш. Для замены VPS сначала выведите прежний из эксплуатации и подтвердите отзыв, затем подключите новый отдельным узлом.':'Новые подписки больше не будут выдавать этот VPS. Узел останется в списке до подтверждения отзыва со всех назначений.'));
 submit(title,async()=>{const r=await api('nodes/'+server.id+(reconnect?'/reconnect':'/retire'),'POST',{revision:server.revision});if(reconnect&&r.key)showKey(r,true);else dialog.close();await refresh();});
}
function confirmRetirement(server){
 open('Завершить вывод VPS · '+server.label);fields.append(node('p','Это действие разрешено только после фактического удаления всех управляемых UUID непосредственно на VPS. Не подтверждайте при недоступном сервере без доказательства отзыва.'));
 const c=field(' Я проверил отсутствие прежних управляемых UUID на VPS.','checkbox');
 submit('Подтвердить локальный отзыв',async()=>{if(!c.checked)throw Error('Сначала подтвердите проверку на VPS.');await api('nodes/'+server.id+'/retire/confirm','POST',{revision:server.revision,confirmed:true,proof:'local_revocation_verified'});dialog.close();await refresh();});
}
function maintenanceDialog(server){
 open('План перенастройки VPS');
 const rel=state.agentRelease;
 if(!rel?.ready||!rel.capabilities?.deploy_vps){fields.append(node('p','Нужен проверенный подписанный выпуск агента 1.3.0. Для существующего VPS доступна диагностика без изменений.','notice warning'));return;}
 const cut=rel.command.lastIndexOf(' --panel ');if(cut<0){inform(formMessage,'Не удалось подготовить безопасную команду.');return;}
 const base=rel.command.slice(0,cut);
 fields.append(node('p','Сначала выполни план на том же VPS. Он ничего не меняет и покажет расхождения. Автоматическое применение ограничено конфигурацией, ранее установленной этим мастером, для которой можно гарантировать безопасный откат. Произвольный внешний VPS не будет изменён.','hint'));
 const domain=field('Домен VPS','text',server?.sni??''),email=field('E-mail для Certbot','email');
 const plan=field('Команда проверки','textarea');plan.readOnly=true;plan.closest('label').hidden=true;
 const planId=field('PLAN_ID','text');planId.autocomplete='off';planId.maxLength=64;
 const attested=field('План проверен; согласен на краткий перезапуск Xray','checkbox');
 const apply=field('Команда применения','textarea');apply.readOnly=true;apply.closest('label').hidden=true;
 const quote=x=>"'"+String(x).replaceAll("'","'\''")+"'";
 const params=()=>{const d=domain.value.trim().toLowerCase(),m=email.value.trim();
  if(!/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(d)||!/^[-a-zA-Z0-9_.+]+@[-a-zA-Z0-9.]+$/.test(m))throw Error('Укажи корректный публичный домен и e-mail.');return ' --domain '+quote(d)+' --email '+quote(m);};
 const controls=node('div',undefined,'row-actions'),applyControls=node('div',undefined,'row-actions');fields.append(controls,applyControls);
 const generatePlan=button('Подготовить команду плана',()=>{try{plan.value=base+' --deploy-vps reconfigure-plan'+params();plan.closest('label').hidden=false;planCopy.hidden=false;inform(formMessage,'');}catch(e){inform(formMessage,e.message);}});
 const planCopy=button('Копировать план',()=>navigator.clipboard.writeText(plan.value).then(()=>inform(formMessage,'План скопирован.')).catch(()=>{plan.select();inform(formMessage,'Команда выделена.');}));planCopy.hidden=true;
 const generateApply=button('Подготовить команду применения',()=>{try{const id=planId.value.trim();if(!plan.value||!attested.checked||! /^[a-f0-9]{64}$/.test(id))throw Error('Сначала выполни и проверь вывод плана, вставь актуальный PLAN_ID и подтверди краткий перезапуск.');apply.value=base+' --deploy-vps reconfigure-apply'+params()+' --plan-id '+quote(id);apply.closest('label').hidden=false;applyCopy.hidden=false;inform(formMessage,'');}catch(e){inform(formMessage,e.message);}});
 const applyCopy=button('Копировать применение',()=>navigator.clipboard.writeText(apply.value).then(()=>inform(formMessage,'Команда скопирована.')).catch(()=>{apply.select();inform(formMessage,'Команда выделена.');}));applyCopy.hidden=true;controls.append(generatePlan,planCopy);applyControls.append(generateApply,applyCopy);
 const clearApply=()=>{apply.value='';apply.closest('label').hidden=true;applyCopy.hidden=true;};
 const clearPlan=()=>{plan.value='';plan.closest('label').hidden=true;planCopy.hidden=true;planId.value='';attested.checked=false;clearApply();};
 domain.oninput=email.oninput=clearPlan;planId.oninput=attested.onchange=clearApply;
 if(server?.id)api('nodes/'+server.id+'/config').then(cfg=>{if(fields.contains(domain)&&!domain.value)domain.value=cfg.model?.sni??'';}).catch(()=>{});
}
function diagnosticDialog(server){
 open('Диагностика · '+server.label);
 for(const [k,v] of [['Связь',contactState(server.last_seen).label],['Локальная проверка',localHealth(server)[0]],['Последняя проверка',time(server.checked_at)],['Xray',server.xray_version],['Nginx',server.nginx_version],['Агент',server.agent_version],['Статистика',server.stats_ok===1?'Доступна':server.stats_ok===0?'Ошибка':'Нет данных'],['Последний замер',time(server.stats_checked_at)],['DNS',server.dns_ok===1||server.dns_ok===true?'Успешна':server.dns_ok===0||server.dns_ok===false?'Ошибка':'Нет данных'],['TLS',server.tls_ok===1||server.tls_ok===true?'Успешна':server.tls_ok===0||server.tls_ok===false?'Ошибка':'Нет данных'],['Срок сертификата',time(server.cert_expires_at)],['Проблема',server.issue||server.stats_issue||'—']])fields.append(node('p',k+': '+(v??'Нет данных')));
 const rows=state.assignments.filter(a=>a.node_id===server.id).map(a=>{const u=state.users.find(u=>u.id===a.user_id);return [u?.name??a.user_id,u?status(a,u)[0]:(a.revocation??'Нет данных')];});fields.append(table(['Пользователь','Доступ'],rows,'Нет назначений.'));
}
function renderArchive(){
 const mount=node('section',undefined,'detail-body');list.append(mount);mount.append(node('p','Загрузка…'));
 api('archive').then(data=>{if(!mount.isConnected)return;mount.replaceChildren();mount.append(node('h2','Пользователи'));mount.append(table(['Обезличенный ID','Трафик'],(data.users??[]).map(u=>[compact(u.id),button('Трафик',()=>{open('Трафик · '+u.id);dialog.classList.add('wide');trafficView(fields,api,u);})]),'Архив пользователей пуст.'));mount.append(node('h2','Серверы'),table(['Сервер','ID'],(data.nodes??[]).map(n=>[n.label??n.id,compact(n.id)]),'Архив серверов пуст.'));}).catch(e=>{if(mount.isConnected)mount.textContent=e.message;});
}
function versionText(value,latest){
 const compare=(a,b)=>{const x=String(a).replace(/^v/,'').split('.').map(Number),y=String(b).replace(/^v/,'').split('.').map(Number);if(x.some(Number.isNaN)||y.some(Number.isNaN))return false;for(let i=0;i<Math.max(x.length,y.length);i++){if((x[i]||0)!==(y[i]||0))return (x[i]||0)<(y[i]||0);}return false;};
 return node('span',value||'Нет данных',latest&&value&&compare(value,latest)?'badge pending':'');
}
function releaseValue(v){return typeof v==='string'?v:(v?.version??v?.tag??'Нет данных');}
function renderGeo(){
 const mount=node('div',undefined,'geo-block');list.append(mount);
 async function draw(){
  mount.replaceChildren(node('p','GeoData · загрузка…'));
  try{
   const a=await api('geodata');if(!mount.isConnected)return;
   const activeRelease=releaseValue(a.active),available=releaseValue(a.available),previous=releaseValue(a.previous);
   mount.replaceChildren(node('h3','GeoData'),node('p','Активный выпуск: '+activeRelease+' · Доступен: '+available+' · Проверка: '+time(a.checked_at)+(a.issue==='check_failed'?' · Ошибка источника':'')));
   const command=(name,path,body={},confirm=false)=>button(name,async()=>{if(confirm){open(name+'?');fields.append(node('p','Изменится выпуск, используемый при генерации подписок. Загрузка файлов клиентом проверяется отдельно.'));submit(name,async()=>{await api('geodata/'+path,'POST',body);routeCatalog=null;dialog.close();await draw();});}else{try{await api('geodata/'+path,'POST',body);routeCatalog=null;await draw();}catch(e){inform(message,e.message);}}});
   const group=node('div',undefined,'row-actions');group.append(command('Проверить обновления','check'));
   if(available!=='Нет данных'&&available!==activeRelease){if(a.available_verified&&a.rollback_ready)group.append(command('Активировать','activate',{version:available},true));else mount.append(node('p','Активация пока недоступна: '+(a.available_verified?'нет проверенного выпуска для отката.':'ожидается проверенное immutable-зеркало.'),'hint'));}
   if(previous!=='Нет данных'&&a.rollback_ready)group.append(command('Вернуть предыдущий','rollback',{},true));mount.append(group);
  }catch(e){if(mount.isConnected)mount.textContent='GeoData · '+e.message;}
 }void draw();
}
function render() {
  const [title, note, create] = pages[page];
  $('#page-title').textContent = title;
  $('#page-note').textContent = note;
  $('#create').hidden = !create || !state;
  $('#create').textContent = create;
  for (const nav of document.querySelectorAll('.nav')) {
    if (nav.dataset.page === page) nav.setAttribute('aria-current', 'page');
    else nav.removeAttribute('aria-current');
  }
  const summary = $('#metrics');
  summary.replaceChildren();
  list.replaceChildren();
  if (!state) return;
  const wizardShown=page==='nodes' && wiz.active();
  document.body.classList.toggle('wizard-open',wizardShown);$('#create').hidden=wizardShown||!create;$('#metrics').hidden=list.hidden=wizardShown;$('.page-header').hidden=wizardShown;
  void wiz.sync();
  if(wizardShown)return;
  if (page === 'users') {
    if(userDetail){renderUserDetail();return;}
    const summaryGroup=node('details',undefined,'summary-group');summaryGroup.open=summaryOpen;
    summaryGroup.append(node('summary','Сводка'));summaryGroup.ontoggle=()=>{summaryOpen=summaryGroup.open;};
    const cards=node('div',undefined,'metrics'),now=Date.now();
    const latest=releaseValue(state.xrayRelease??state.releases?.xray);
    const geo=state.geodata??state.geoData??{};const checked=state.xrayRelease?.checked_at;
    cards.append(metric('Активные',state.users.filter(active).length),metric('Истекают за 7 дней',state.users.filter(u=>active(u)&&u.expires_at!==null&&u.expires_at-now<=7*86400000).length),metric('VPS без связи',state.nodes.filter(n=>contactState(n.last_seen,now).kind==='error').length),metric('Ошибки синхронизации',state.assignments.filter(a=>a.reported==='error'&&a.reported_version===a.desired_version).length),metric('Стабильный Xray · '+(state.xrayRelease?.issue?'Ошибка обновления; ':'')+(checked?time(checked):'Нет проверки'),latest),metric('GeoData · '+(geo.checked_at?time(geo.checked_at):'Нет проверки'),releaseValue(geo.active)+' / '+releaseValue(geo.available)));
    summaryGroup.append(cards);summary.append(summaryGroup);
    const toolbar=node('div',undefined,'toolbar');
    const input=node('input');input.type='search';input.placeholder='Поиск по имени';input.setAttribute('aria-label',input.placeholder);input.value=search;
    const label=node('label',' Только активные','filter-label'),toggle=node('input');toggle.type='checkbox';toggle.checked=onlyActive;label.prepend(toggle);
    function update(){menuOpen?.close();list.lastElementChild.replaceWith(userTable());}
    input.oninput=()=>{search=input.value;update();};toggle.onchange=()=>{onlyActive=toggle.checked;update();};
    toolbar.append(input,label);list.append(toolbar,userTable());
  } else if (page === 'nodes') {
    const pending=state.enrollments??[];
    if(pending.length){
      const section=node('section',undefined,'pending-section');section.append(node('h2','Подключения в процессе'));
      for(const e of pending){const line=node('div',undefined,'pending-row'), desc=node('div');
        desc.append(node('strong',e.label||'Новый VPS'),node('small',statusLabel(e.status)+' · '+time(e.expires_at)));line.append(desc,button('Открыть заявку',()=>wiz.open(e.id)));section.append(line);}
      list.append(section);
    }
    if(!state.nodes.length){list.append(node('p','Подключите первый VPS кнопкой выше.','empty'));return;}
    const latest=releaseValue(state.xrayRelease??state.releases?.xray);
    const rows=state.nodes.map(server=>{
      const c=contactState(server.last_seen),[local,cl]=localHealth(server);
      const n=button(server.label,()=>diagnosticDialog(server),'record-name truncate');n.title=server.label;
      const menu=rowMenu(server.label,[['Диагностика',()=>diagnosticDialog(server)],['Изменить конфигурацию',()=>nodeConfigDialog(server),server.lifecycle==='retiring'],['План перенастройки VPS',()=>maintenanceDialog(server),server.lifecycle==='retiring'],['Назначить пользователя',()=>assignNode(server.id),server.lifecycle==='retiring'],['Переподключить агента',()=>nodeLife(server,true),server.lifecycle==='retiring'],['Вывести из эксплуатации',()=>nodeLife(server,false),server.lifecycle==='retiring'],...(server.lifecycle==='retiring'?[['Подтвердить локальный отзыв',()=>confirmRetirement(server)]]:[])]);
      return [n,node('span',server.lifecycle==='retiring'?'Ожидает отзыва':server.lifecycle==='reconnecting'?'Переподключение':'Активен','badge '+(server.lifecycle==='active'?'ready':'pending')),versionText(server.xray_version,latest),versionText(server.nginx_version),versionText(server.agent_version),node('span',c.label,'badge '+c.kind),node('span',local,'badge '+cl),menu];
    });
    const t=table(['Сервер','Статус','Xray','Nginx','Агент','Связь','Локальная проверка',''],rows,'');t.classList.add('node-table','responsive-table');list.append(t);
  } else if (page === 'routes') {
    renderGeo();
    const rows = state.routeSets.map(set => {
      const name=button(set.name,()=>routeSetDialog(set),'record-name truncate');name.title=set.name;return [name,set.mode==='selective'?'Выборочный VPN':'Исключения из VPN',set.user_count,rowMenu(set.name,[['Изменить',()=>routeSetDialog(set)],['Удалить',()=>removeRouteSet(set),set.user_count>0]])];
    });
    const t=table(['Набор','Режим','Пользователей',''],rows,'Наборов маршрутов пока нет.');t.classList.add('route-table','responsive-table');list.append(t);
  } else if(page==='archive'){renderArchive();
  } else {
    const actionLabels = {
      'enrollment.issued':'Создано приглашение','enrollment.cancelled':'Приглашение отменено','enrollment.approved':'Подключение подтверждено','node.client_checked':'Доступ проверен оператором','node.client_unchecked':'Снята отметка проверки',
      'node.created': 'Добавлен сервер',
      'node.renamed': 'Переименован сервер',
      'node.config_updated': 'Изменена конфигурация сервера',
      'node.key_rotated': 'Сменён ключ агента',
      'user.created': 'Создан пользователь',
      'user.updated': 'Изменён пользователь',
      'user.disabled': 'Пользователь заблокирован',
      'user.enabled': 'Пользователь разблокирован',
      'user.link_rotated': 'Сменена ссылка',
      'user.delete_requested':'Запрошено удаление пользователя','user.deleted':'Пользователь обезличен','node.reconnect':'Агент переподключён','node.retire_requested':'Запрошен вывод VPS','node.retired':'VPS выведен из эксплуатации',
      'route_set.created': 'Добавлен набор маршрутов',
      'route_set.updated': 'Изменён набор маршрутов',
      'route_set.deleted': 'Удалён набор маршрутов',
    };
    const rows = state.audit.map(event => [time(event.at), event.actor, actionLabels[event.action] ?? event.action,
      state.users.find(user => user.id === event.target)?.name ?? event.target]);
    list.append(table(['Время', 'Администратор', 'Действие', 'Запись'], rows, 'Действий пока нет.'));
  }
}

function field(label, kind, value = '', parent = fields) {
  const wrapper = node('label', label);
  const input = node(kind === 'textarea' || kind === 'select' ? kind : 'input');
  if (input.tagName === 'INPUT') input.type = kind;
  input.value = value;
  wrapper.append(input);
  parent.append(wrapper);
  return input;
}

function open(title) {
  $('#dialog-title').textContent = title;
  fields.replaceChildren();
  fields.oninput = null;
  actions.replaceChildren();
  form.onsubmit = event => event.preventDefault();
  inform(formMessage, '');
  if (!dialog.open) dialog.showModal();
}

function submit(label, action) {
  const save = node('button', label, 'primary');
  save.type = 'submit';
  actions.append(save);
  form.onsubmit = async event => {
    event.preventDefault();
    save.disabled = true;
    inform(formMessage, '');
    try {
      await action();
    } catch (error) {
      inform(formMessage, error.message);
    } finally {
      save.disabled = false;
    }
  };
}

function expiryInput(ms) {
  if (!ms) return '';
  const datetime = new Date(ms);
  return new Date(ms - datetime.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function userDialog(user, preselected) {
  open(user ? 'Изменить пользователя' : 'Добавить пользователя');
  const name = field('Имя', 'text', user?.name);
  name.required = true;
  name.maxLength = 100;
  const expiry = field('Действует до (местное время)', 'datetime-local', expiryInput(user?.expires_at));
  const enabled = field(' Доступ включён ', 'checkbox');
  enabled.checked = user ? Boolean(user.enabled) : true;
  const routeSet = field('Набор маршрутов', 'select');
  routeSet.add(new Option('Без маршрутов', ''));
  for (const set of state.routeSets) routeSet.add(new Option(set.name, set.id));
  routeSet.value = user?.route_set_id ?? '';
  const box = node('fieldset');
  box.append(node('legend', 'Серверы'));
  const selected = new Set(state.assignments.filter(item => item.user_id === user?.id && item.selected).map(item => item.node_id));
  if(preselected)selected.add(preselected);
  const choices = state.nodes.filter(s=>s.lifecycle!=='retiring'||selected.has(s.id)).map(server => {
    const label = node('label');
    const input = node('input');
    input.type = 'checkbox';
    input.value = server.id;
    input.checked = selected.has(server.id);
    label.append(input, ' ', server.label);
    box.append(label);
    return input;
  });
  if (!choices.length) box.append(node('p', 'Серверы можно назначить после их добавления.'));
  fields.append(box);
  submit('Сохранить', async () => {
    const response = await api(user ? 'users/' + user.id : 'users', user ? 'PATCH' : 'POST', {
      name: name.value, enabled: enabled.checked, expires_at: expiry.value ? new Date(expiry.value).getTime() : null,
      nodes: choices.filter(choice => choice.checked).map(choice => choice.value), version: user?.version,
      route_set_id: routeSet.value || null,
    });
    await refresh();
    if (response.token) await linkDialog({ id: response.id, name: name.value });
    else dialog.close();
  });
}

function categoryPicker(label, kind, codes, selectedCodes, change) {
  const group = node('fieldset', undefined, 'route-category');
  const picker = node('div', undefined, 'route-picker');
  const input = node('input');
  input.placeholder = 'Найти категорию';
  input.setAttribute('aria-label', label);
  input.setAttribute('list', 'route-catalog-' + kind);
  const options = node('datalist');
  options.id = 'route-catalog-' + kind;
  options.append(...codes.map(code => new Option(code, code)));
  const allowed = new Set(codes);
  const selected = new Set(selectedCodes);
  const selection = node('div', undefined, 'route-selection');
  function draw() {
    selection.replaceChildren(...[...selected].map(code => {
      const item = button(code + ' ×', () => {
        selected.delete(code);
        draw();
        change();
      });
      item.setAttribute('aria-label', 'Удалить ' + label + ' ' + code);
      return item;
    }));
  }
  function add() {
    const code = input.value.trim().toLowerCase();
    if (!allowed.has(code)) {
      inform(formMessage, errors.unknown_geodata_category);
      return;
    }
    selected.add(code);
    input.value = '';
    inform(formMessage, '');
    draw();
    change();
  }
  input.addEventListener('keydown', event => {
    if (event.key === 'Enter' && input.value.trim()) {
      event.preventDefault();
      add();
    }
  });
  picker.append(input, button('Добавить', add));
  group.append(node('legend', label), picker, options, selection);
  fields.append(group);
  draw();
  return selected;
}

async function routeSetDialog(set) {
  open(set ? 'Изменить набор' : 'Добавить набор');
  const loading = node('p', 'Загрузка каталога GeoData…');
  fields.append(loading);
  try {
    routeCatalog ??= await api('routes/catalog');
  } catch (error) {
    if (loading.isConnected) inform(formMessage, error.message);
    return;
  }
  if (!loading.isConnected || !dialog.open) return;
  loading.remove();
  const name = field('Название', 'text', set?.name);
  name.required = true;
  name.maxLength = 80;
  fields.append(node('p', 'Назначено пользователям — ' + (set?.user_count ?? 0)
    + '. Изменения появятся при обновлении подписки.', 'route-note'));
  const mode=field('Режим','select');mode.add(new Option('Исключения из VPN','exclude'));mode.add(new Option('Выборочный VPN','selective'));mode.value=set?.mode??'exclude';
  const explanation=node('p','','hint');const describe=()=>{explanation.textContent=mode.value==='selective'?'Совпадения → VPN; остальной трафик → напрямую.':'Совпадения → напрямую; остальной трафик → VPN.';};mode.onchange=describe;describe();fields.append(explanation);
  const domains = field('Домены (по одному на строку)', 'textarea', set?.rules.domains.join('\n'));
  const ips = field('IPv4, IPv6 и CIDR (по одному на строку)', 'textarea', set?.rules.ips.join('\n'));
  for (const input of [domains, ips]) {
    input.spellcheck = false;
    input.className = 'route-lines';
  }
  const output = node('pre', undefined, 'route-preview');
  output.hidden = true;
  output.setAttribute('aria-live', 'polite');
  let previewRevision = 0;
  const clearPreview = () => {
    previewRevision += 1;
    output.hidden = true;
  };
  fields.oninput = clearPreview;
  const geosite = categoryPicker('GeoSite', 'geosite', routeCatalog.geosite, set?.rules.geosite, clearPreview);
  const geoip = categoryPicker('GeoIP', 'geoip', routeCatalog.geoip, set?.rules.geoip, clearPreview);
  fields.append(node('p', 'Базы GeoData ' + routeCatalog.version, 'route-note'));
  const payload = () => ({
    name: name.value, mode:mode.value, domains: domains.value.split(/\r?\n/), ips: ips.value.split(/\r?\n/),
    geosite: [...geosite], geoip: [...geoip], version: set?.version,
  });
  if (state.nodes.length) {
    const server = field('Сервер для просмотра', 'select');
    for (const item of state.nodes) server.add(new Option(item.label, item.id));
    const client = field('Клиент для просмотра', 'select');
    client.add(new Option('OneXray', 'onexray'));
    client.add(new Option('Happ', 'happ-native'));
    client.add(new Option('Happ JSON', 'happ'));
    const preview = button('Показать правила', async () => {
      preview.disabled = true;
      inform(formMessage, '');
      clearPreview();
      const currentPreview = previewRevision;
      try {
        const request = { ...payload(), node_id: server.value, format: client.value };
        const result = await api('routes/preview', 'POST', request);
        if (currentPreview !== previewRevision || !output.isConnected) return;
        output.textContent = JSON.stringify(result, null, 2);
        output.hidden = false;
      } catch (error) {
        if (output.isConnected && currentPreview === previewRevision) inform(formMessage, error.message);
      } finally {
        preview.disabled = false;
      }
    });
    fields.append(preview, output);
  }
  submit('Сохранить', async () => {
    await api(set ? 'routes/' + set.id : 'routes', set ? 'PATCH' : 'POST', payload());
    await refresh();
    dialog.close();
  });
}

function removeRouteSet(set) {
  open('Удалить набор «' + set.name + '»?');
  submit('Удалить', async () => {
    await api('routes/' + set.id, 'DELETE', { version: set.version });
    await refresh();
    dialog.close();
  });
}

function copyButton(input, label, parent = actions) {
  const copy = button(label, async () => {
    try {
      await navigator.clipboard.writeText(input.value);
      inform(formMessage, 'Скопировано.');
    } catch {
      input.select();
      inform(formMessage, 'Ссылка выделена. Её можно скопировать вручную.');
    }
  });
  parent.append(copy);
}

function showLinks(user, { token, vless }, directOnly=false) {
  open((directOnly?'Прямые ссылки · ':'Подписка · ') + user.name);
  const links = [
    ['OneXray', 'format=onexray'],
    ['Happ', 'format=happ-native'],
    ['Happ JSON', 'format=happ&happ_inbound=socks'],
  ];
  if(!directOnly)for (const [label, query] of links) {
    const input = field(label, 'text', state.publicOrigin + '/sub/' + token + '?' + query);
    input.readOnly = true;
    copyButton(input, 'Копировать ' + label);
  }
  const direct = node('fieldset');
  direct.append(node('legend', 'Прямые ссылки VLESS'),node('p','Ссылки на узлы без набора маршрутов.'));
  if (!vless.length) direct.append(node('p', 'Ссылки VLESS появятся после выдачи доступа на сервере.'));
  for (const { label, url } of vless) {
    const name = 'VLESS · ' + label;
    const row = node('div');
    const input = field(name, 'text', url, row);
    input.readOnly = true;
    copyButton(input, 'Копировать ' + name, row);
    direct.append(row);
  }
  if(directOnly){fields.append(direct);return;}
  actions.append(button('Сменить ссылку', () => {
    open('Сменить ссылку?');
    fields.append(node('p', 'Прежний URL перестанет выдавать подписку. После смены новый URL нужно импортировать в клиент.'));
    submit('Сменить ссылку', async () => {
      await api('users/' + user.id + '/link', 'POST');
      await linkDialog(user);
      await refresh();
    });
  }));
}

async function linkDialog(user,directOnly=false) {
  open((directOnly?'Прямые ссылки · ':'Подписка · ') + user.name);
  const loading = node('p', 'Загрузка ссылок…');
  fields.append(loading);
  try {
    const response = await api('users/' + user.id + '/link');
    if (dialog.open && loading.isConnected) showLinks(user, response, directOnly);
  } catch (error) {
    if (dialog.open && loading.isConnected) {
      loading.remove();
      inform(formMessage, error.message);
    }
  }
}

async function nodeConfigDialog(server) {
  open('Изменить конфигурацию · ' + server.label);
  const loading = node('p', 'Загрузка конфигурации…');
  fields.append(loading);
  try {
    const config = await api('nodes/' + server.id + '/config');
    if (dialog.open && loading.isConnected) nodeDialog(config);
  } catch (error) {
    if (dialog.open && loading.isConnected) {
      loading.remove();
      inform(formMessage, error.message);
    }
  }
}

function nodeDialog(config){
 open(config?'Изменить конфигурацию · '+config.label:'Добавить сервер вручную');
 const label=field('Имя сервера','text',config?.label??''),inbound=field('Тег inbound','text',config?.inbound??'');
 label.required=inbound.required=true;label.maxLength=60;inbound.maxLength=100;inbound.readOnly=!!config;
 let model=config?.model??{version:1,transport:'xhttp',port:443,mode:'auto',alpn:['h2']};
 const address=field('Публичный адрес','text'),port=field('Порт','number'),sni=field('TLS SNI','text'),path=field('XHTTP путь','password'),host=field('XHTTP Host','text'),mode=field('Режим XHTTP','select'),alpn=field('ALPN (через запятую)','text'),fp=field('TLS fingerprint','text');
 for(const m of ['auto','packet-up','stream-up','stream-one'])mode.add(new Option(m,m));
 const reveal=button('Показать / скрыть путь',()=>{path.type=path.type==='password'?'text':'password';});fields.append(reveal);
 for(const f of [address,port,sni,path])f.required=true;port.min=1;port.max=65535;
 function populate(){address.value=model.address??'';port.value=model.port??443;sni.value=model.sni??'';path.value=model.path??'';host.value=model.host??'';mode.value=model.mode??'auto';alpn.value=(model.alpn??[]).join(',');fp.value=model.fingerprint??'';}
 populate();
 if(!config)importBox(fields,({client,label:proposed})=>{if(client.transport!=='xhttp')throw Error('unsupported_transport');const {flow,...rest}=client;model={version:1,...rest};if(!label.value)label.value=proposed;populate();});
 fields.append(node('p','Одна модель XHTTP/TLS. Дополнительные параметры клиента сохраняются без изменения. Для существующих VPS поля должны совпадать с фактическим входом.','hint'));
 const checkBox=config?field(' Я проверил: прежний адрес и путь по ранее выданным ссылкам продолжают работать.','checkbox'):null;if(checkBox)checkBox.closest('label').hidden=true;
 if(checkBox){const check=()=>{checkBox.checked=false;checkBox.closest('label').hidden=!['address','port','sni','path','host'].some((k)=>String(config.model?.[k]??'')!==String(({address:address.value,port:port.value,sni:sni.value,path:path.value,host:host.value})[k]));};for(const input of [address,port,sni,path,host])input.addEventListener('input',check);}
 submit(config?'Сохранить':'Добавить сервер',async()=>{
   const candidate={...model,version:1,transport:'xhttp',address:address.value.trim(),port:Number(port.value),sni:sni.value.trim(),path:path.value,mode:mode.value};
   for(const [k,v] of [['host',host.value.trim()],['alpn',alpn.value.split(',').map(a=>a.trim()).filter(Boolean)],['fingerprint',fp.value.trim()]]){if(v.length)candidate[k]=v;else delete candidate[k];}
   let normalized;try{normalized=normalizeNodeModel(candidate);}catch(e){throw Error('Проверь параметры узла: '+e.message);}
   if(!normalized)throw Error('Проверь параметры узла XHTTP/TLS.');
   const payload={label:label.value,inbound:inbound.value,model:normalized};
   if(checkBox?.checked)payload.old_entry_verified=true;
   if(config){await api('nodes/'+config.id+'/config','PATCH',{...payload,revision:config.revision});dialog.close();await refresh();}
   else{const r=await api('nodes','POST',payload);await refresh();showKey(r);}
 });
}
function showKey(result,reconnect=false) {
  open(reconnect?'Переподключение агента · новый ключ':'Ключ агента');
  const id = field('XRPANEL_NODE_ID', 'text', result.id);
  const key = field('XRPANEL_AGENT_KEY', 'password', result.key);
  id.readOnly = key.readOnly = true;
  fields.append(node('p', 'Ключ показывается один раз. Сохрани его в окружении агента.'));
  copyButton(id, 'Копировать ID');
  copyButton(key, 'Копировать ключ');
  if(reconnect){
    const rel=state.agentRelease;
    fields.append(node('p','Запускай только на прежнем VPS с сохранёнными локальными файлами. ID, state, очередь и UUID не удаляй. Новый ключ вводится в скрытом запросе терминала.','hint'));
    if(rel?.ready&&rel.capabilities?.stats){const command=field('Проверенная команда переподключения','textarea',rel.command+' --reconnect');command.readOnly=true;copyButton(command,'Копировать команду');}
    else fields.append(node('p','Текущий подписанный выпуск не поддерживает автопереподключение. Вручную обнови только XRPANEL_AGENT_KEY в существующем защищённом agent.env на прежнем сервере, не меняя ID, затем перезапусти службу xrpanel-agent. Проверь первый отчёт и восстановление доступа.','notice warning'));
  }

}

function nodeRenameDialog(server) {
  open('Переименовать сервер');
  const label = field('Имя сервера', 'text', server.label);
  label.required = true;
  label.maxLength = 60;
  label.focus();
  submit('Сохранить', async () => {
    await api('nodes/' + server.id, 'PATCH', { label: label.value });
    dialog.close();
    await refresh();
  });
}

function nodeKeyDialog(server) {
  open('Сменить ключ · ' + server.label);
  fields.append(node('p', 'Агент возобновит синхронизацию после установки нового ключа.'));
  submit('Сменить ключ', async () => {
    showKey(await api('nodes/' + server.id + '/key', 'POST'));
    await refresh();
  });
}

const navPanel=$('.sidebar');const navToggle=$('#nav-toggle');
function closeNav(){navPanel.classList.remove('drawer-open');navToggle.setAttribute('aria-expanded','false');}
navToggle.onclick=()=>{const isOpen=navPanel.classList.toggle('drawer-open');navToggle.setAttribute('aria-expanded',String(isOpen));if(isOpen)navPanel.querySelector('.nav')?.focus();};
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&navPanel.classList.contains('drawer-open')){closeNav();navToggle.focus();}});
for (const nav of document.querySelectorAll('.nav')) {
  nav.addEventListener('click',()=>{closeNav();const target='#'+(nav.dataset.page==='nodes'?'servers':nav.dataset.page);if(location.hash===target)routePage();else location.hash=target;});
}
function assignNode(id){
 const server=state.nodes.find(n=>n.id===id);open('Назначить пользователя');fields.append(node('p','Выбери пользователя для сервера '+(server?.label??'')+'. Подписка появится после подтверждения назначения агентом.','hint'));
 const select=field('Пользователь','select');select.add(new Option('Новый пользователь',''));for(const u of state.users)select.add(new Option(u.name,u.id));
 submit('Продолжить',async()=>userDialog(state.users.find(u=>u.id===select.value),id));
}
let lastScroll;
const wiz=wizardController({root:$('#onboard'),api,getState:()=>state,showList:show=>{list.hidden=!show;},assign:async id=>{await refresh(true);assignNode(id);},manual:()=>nodeDialog(),maintenance:params=>maintenanceDialog(params),changed:()=>refresh(true)});
function routePage(){const h=location.hash,m=/^#user\/([a-f0-9-]{36})(?:\/(traffic))?$/.exec(h);userDetail=m?.[1]??null;detailTab=m?.[2]??'access';page=/^#(?:connect-vps|servers|server\/)/.test(h)?'nodes':h==='#routes'?'routes':h==='#audit'?'audit':h==='#archive'?'archive':'users';render();}
window.addEventListener('hashchange',routePage);
const createActions = { users: userDialog, nodes: ()=>wiz.start(), routes: routeSetDialog };
$('#create').addEventListener('click', () => createActions[page]?.());
$('.close').addEventListener('click', () => dialog.close());
dialog.addEventListener('close', () => {
  dialog.classList.remove('wide');
  fields.replaceChildren();
  actions.replaceChildren();
  form.onsubmit = null;
  render();
});
routePage();
inform(message, 'Загрузка…');
await refresh();
setInterval(() => { if (!document.hidden) void refresh(true); }, 10000);
