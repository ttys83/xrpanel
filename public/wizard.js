import { normalizeClient } from './client-model.js';
import { parseVless } from './vless-import.js';
const $=(t,text,cl)=>{const e=document.createElement(t);if(text!==undefined)e.textContent=text;if(cl)e.className=cl;return e;};
const btn=(text,action,cl)=>{const e=$('button',text,cl);e.type='button';e.addEventListener('click',action);return e;};
const dt=t=>new Intl.DateTimeFormat('ru',{hour:'2-digit',minute:'2-digit'}).format(t);
const prettify=v=>JSON.stringify(v,null,2);
const statusNames={issued:'Ожидаем VPS',pending:'Агент найден',needs_input:'Нужны данные',ready:'Готово к подтверждению',approved:'Ожидает агента',connected:'Подключён',expired:'Истёк срок',cancelled:'Отменено'};
export const statusLabel=s=>statusNames[s]??s;
const sourceNames={detected:'С VPS',vless:'Из VLESS',manual:'Вручную'};
const problems={waiting_agent:'Пока агент не подключён, ничего не меняется.',choose_inbound:'Выбери локальный inbound. Внешняя ссылка не выбирает его за тебя.',
 missing_fields:'Заполни недостающие внешние параметры или вставь рабочую ссылку.',missing_label:'Укажи уникальное имя сервера.',
 probe_stale:'Данные агента устарели. Возобнови установщик на VPS для новой проверки.',api_unavailable:'Локальный HandlerService не ответил.',
 service_missing:'Не найдена активная служба Xray.',ambiguous_service:'Найдено несколько служб. Укажи нужную через --unit.',
 api_public:'API Xray не ограничен loopback. Не подключай публичный API.',unsupported_version:'Установленная версия Xray не поддерживает нужные команды API.',
 config_unknown:'Не удалось определить конфигурацию. Передай --config, --confdir или --unit.',no_inbound:'Нет поддерживаемого VLESS inbound.',
 xray_missing:'Не найден исполняемый файл Xray.',probe_failed:'GetInboundUsers для этого inbound не прошёл.',flow_unknown:'Выбери flow для новых пользователей.',
 local_mismatch:'Внешний профиль не соответствует выбранному inbound или flow.',invalid_template:'Проверь клиентские JSON.'};
function copy(target,control){return navigator.clipboard.writeText(target).then(()=>{const old=control.textContent;control.textContent='Скопировано';setTimeout(()=>{if(control.isConnected)control.textContent=old;},1300);});}
function alertText(e,msg){e.textContent=msg;e.hidden=!msg;}
function field(parent,name,kind,value='',options=[]){
 const l=$('label',undefined,'wizard-field');const cap=$('span',name),i=$(kind==='select'?'select':kind==='textarea'?'textarea':'input');
 i.setAttribute('aria-label',name);if(i.tagName==='INPUT')i.type=kind;i.autocomplete='off';i.spellcheck=false;
 if(kind==='select')for(const [v,t] of options)i.add(new Option(t,v));i.value=value??'';
 const hint=$('small','','source');l.append(cap,i,hint);parent.append(l);return {i,l,hint};
}
export function importBox(parent,onValue,opened=false){
 const wrap=$('section',undefined,'vless-box');const show=btn('Импортировать VLESS',()=>{area.hidden=!area.hidden;show.setAttribute('aria-expanded',String(!area.hidden));wrap.dataset.editing=area.hidden?'no':'yes';if(!area.hidden)input.focus();});
 const area=$('div',undefined,'vless-fields');area.hidden=!opened;show.setAttribute('aria-expanded',String(opened));
 const info=$('p','UUID из ссылки будет удалён в этом браузере. В панель уйдут только параметры подключения.','hint');
 const input=field(area,'Рабочая VLESS-ссылка','password').i;input.placeholder='vless://…';input.autocapitalize='none';
 const err=$('p','','inline-error');err.setAttribute('role','alert');err.hidden=true;
 const apply=btn('Применить ссылку',async()=>{try{const parsed=parseVless(input.value);await onValue(parsed);input.value='';area.hidden=true;wrap.dataset.editing='no';show.setAttribute('aria-expanded','false');alertText(err,'');}catch(e){const msg={unsupported_vless_option:'Параметры этой ссылки нельзя перенести без потерь. Неизвестные значения не отправлены.',unsupported_transport:'Поддерживается XHTTP / TLS.',unsafe_tls:'Профили с отключённой проверкой TLS не принимаются.'}[e.message]??'Не удалось разобрать ссылку. Проверь UUID, адрес, порт и параметры.';alertText(err,msg);}});
 area.append(info,apply,err);wrap.append(show,area);parent.append(wrap);return wrap;
}
export function wizardController({root,api,getState,showList,assign,manual,maintenance,changed}){
 let route='',view=null,secret='',secretID='',draft,labels,originMap={},dirty=false,advanced=null,advancedText=null,generation=0,polling=false,busy=false,phase='',timer,ui={},draftVersion=0,editSeq=0;
 const errMsg=m=>{if(ui.error)alertText(ui.error,m??'');};
 const release=()=>getState()?.agentRelease??{ready:false};
 const navigate=hash=>{if(location.hash===hash)void sync();else location.hash=hash;};
 function reset(){root.inert=false;clearInterval(timer);root.replaceChildren();ui={};phase='';dirty=false;advanced=null;advancedText=null;generation++;polling=false;busy=false;editSeq=0;}
 function header(step,title,note){
   root.replaceChildren();const frame=$('div',undefined,'wizard-frame');root.append(frame);
   const top=$('div',undefined,'wizard-top');top.append(btn('‹ Серверы',()=>navigate('#servers'),'back-link'),$('span','ПОДКЛЮЧЕНИЕ VPS','eyebrow'));frame.append(top);
   const steps=$('ol',undefined,'steps');steps.setAttribute('aria-label','Этапы подключения');
   for(const [idx,l] of ['Приглашение','Проверка VPS','Подтверждение'].entries()){const line=$('li',undefined,idx+1===step?'current':idx+1<step?'done':'');if(idx+1===step)line.setAttribute('aria-current','step');line.append($('span',String(idx+1)),document.createTextNode(l));steps.append(line);}
   const head=$('header',undefined,'wizard-title');head.append($('h2',title),$('p',note,'hint'));frame.append(steps,head);
   const body=$('div',undefined,'wizard-body'),err=$('p','','inline-error');err.setAttribute('role','alert');err.hidden=true;frame.append(body,err);ui={body,error:err,frame,head};return body;
 }
 function msgBanner(box,title,copyText,cl='neutral'){const b=$('div',undefined,'notice '+cl);b.append($('strong',title),$('p',copyText));box.append(b);return b;}
 function footer(box){const e=$('div',undefined,'wizard-actions');box.append(e);return e;}
 function showNew(){
  phase='new';const b=header(1,'Новое подключение','Выбери сценарий. Существующие узлы по умолчанию не перенастраиваются.');
  const group=$('fieldset',undefined,'mode-picker');group.append($('legend','Как подключить VPS?'));b.append(group);
  let mode='auto',imported=null;const choices={};
  const rel=release();
  for(const [k,name,note] of [['deploy','Развернуть чистый VPS','Debian 13: Xray, Nginx, TLS, агент'],['auto','Подключить настроенный VPS','Диагностика, без изменения конфигурации'],['vless','Импортировать VLESS','Из рабочей ссылки XHTTP / TLS'],['manual','Вручную','Структурированная конфигурация узла']]){
   const lab=$('label',undefined,'mode-choice'),radio=$('input');radio.type='radio';radio.name='enroll-mode';radio.value=k;radio.checked=k==='auto';radio.disabled=k==='deploy'&&!rel.capabilities?.deploy_vps;
   const text=$('span');text.append($('strong',name),$('small',note+(radio.disabled?' · Нужен новый подписанный агент':'')));lab.append(radio,text);group.append(lab);choices[k]=radio;
   radio.onchange=()=>{mode=k;imp.hidden=mode!=='vless';fresh.hidden=mode!=='deploy';label.closest('label').hidden=mode==='manual';if(k!=='vless')imported=null;create.textContent=k==='manual'?'Открыть редактор':'Создать приглашение';create.disabled=k!=='manual'&&!rel.ready;};
  }
  const label=field(b,'Имя сервера (необязательно)','text').i;label.placeholder='Например, Амстердам';label.maxLength=60;
  const fresh=$('section',undefined,'install-panel');fresh.hidden=true;b.append(fresh);
  const domain=field(fresh,'Домен VPS','text').i,email=field(fresh,'E-mail для Certbot','email').i;
  fresh.append($('p','DNS A/AAAA должны указывать на этот сервер. Порты 80/443 должны быть доступны. Установщик сначала проверит готовность; запуск apply — отдельное действие в терминале.','hint'));
  const imp=$('div');imp.hidden=true;b.append(imp);const importedNote=$('p','','hint');importBox(imp,p=>{if(p.client.transport!=='xhttp')throw Error('unsupported_transport');imported=p;if(!label.value)label.value=p.label;importedNote.textContent='Разобрана ссылка: '+p.client.address+':'+p.client.port;},true);imp.append(importedNote);
  if(rel.ready)b.append($('p','Версия агента '+rel.version+' ('+rel.tag+'). Она не зависит от версии панели.','hint'));
  else msgBanner(b,'Автоустановка пока недоступна','Для агента не настроена доверенная пара версии и SHA-256 официального установщика. Выбери «Вручную».','warning');
  const foot=footer(b);const create=btn('Создать приглашение',async()=>{
   if(busy)return;if(mode==='manual'){manual();return;}if(mode==='vless'&&!imported){errMsg('Сначала примени рабочую VLESS-ссылку.');return;}
   const fqdn=domain.value.trim().toLowerCase(),mail=email.value.trim();
   if(mode==='deploy'&&(!/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(fqdn)||!/^[-a-zA-Z0-9_.+]+@[-a-zA-Z0-9.]+$/.test(mail))){errMsg('Укажи корректный публичный домен и e-mail.');return;}
   busy=true;create.disabled=true;const g=generation;
   try{let x=await api('enrollments','POST',{label:label.value.trim(),mode:mode==='vless'?'vless':'auto'});if(g!==generation)return;
    secret=x.secret;secretID=x.id;delete x.secret;
    if(mode==='deploy')sessionStorage.setItem('xrpanel-deploy:'+x.id,JSON.stringify({domain:fqdn,email:mail}));
    if(imported){try{x=await api('enrollments/'+x.id,'PATCH',{revision:x.revision,client:imported.client,source:'vless'});}catch(e){view=x;navigate('#connect-vps/'+x.id);throw e;}}
    view=x;navigate('#connect-vps/'+x.id);void changed();
   }catch(e){if(g===generation)errMsg(e.message);}finally{busy=false;create.disabled=mode!=='manual'&&!release().ready;}
  },'primary');create.disabled=!rel.ready;foot.append(create);
 }
 function cancelCtl(foot){
  const confirm=$('div',undefined,'confirm-line');confirm.hidden=true;confirm.append($('span','Агент с этим кодом больше не сможет подключиться. '),btn('Да, отменить',async()=>{if(busy)return;busy=true;try{view=await api('enrollments/'+view.id+'/cancel','POST',{});secret='';draw(true);void changed();}catch(e){errMsg(e.message);}finally{busy=false;}}),btn('Оставить',()=>{confirm.hidden=true;}));
  foot.append(btn('Отменить приглашение',()=>{confirm.hidden=!confirm.hidden;},'quiet'),confirm);
 }
 function waiting(){
  let deploy=null;try{deploy=JSON.parse(sessionStorage.getItem('xrpanel-deploy:'+view.id));}catch{};
  const b=header(2,'Ожидаем VPS',deploy?'Развёртывание чистого Debian 13. Сначала проверь план, затем примени.':'Открой терминал нужного сервера. Установщик агента не меняет конфигурацию Xray или Nginx.');
  const panel=$('div',undefined,'install-panel');panel.append($('h3','1. Выполни проверенную команду'));b.append(panel);
  const rel=release();if(rel.ready&&(!deploy||rel.capabilities?.deploy_vps)){
   const quote=v=>"'"+String(v).replaceAll("'","'\''")+"'";
   const display=(title,command)=>{if(title)panel.append($('h3',title));const pre=$('pre',undefined,'command');pre.append($('code',command));panel.append(pre);const cc=btn(title?'Скопировать '+title.toLowerCase():'Скопировать команду',()=>copy(command,cc).catch(()=>errMsg('Скопируй команду из блока вручную.')));panel.append(cc);};
   if(deploy){const suffix=' --domain '+quote(deploy.domain)+' --email '+quote(deploy.email);const cut=rel.command.lastIndexOf(' --panel '),prefix=rel.command.slice(0,cut),panelArgs=rel.command.slice(cut);if(cut<0){errMsg('Не удалось сформировать проверенную команду.');return;}display('План',prefix+' --deploy-vps plan'+suffix);display('Применение',prefix+' --deploy-vps apply'+suffix+panelArgs);}else display('',rel.command);
   panel.append($('p','Агент '+rel.version+' · выпуск '+rel.tag+'. SHA-256 проверяется до запуска.','hint'));}
  else msgBanner(panel,'Нет доверенного установщика','Попроси администратора опубликовать подписанный релиз и настроить его отпечаток.','warning');
  const code=$('div',undefined,'install-panel');code.append($('h3','2. Введи одноразовый код'),$('p','Терминал запросит код отдельно. Символы при вводе скрыты.','hint'));b.append(code);
  if(secret&&secretID===view.id){const v=field(code,'Одноразовый код','password',secret).i;v.readOnly=true;
   const c=btn('Скопировать код',()=>copy(secret,c).catch(()=>{v.type='text';v.select();errMsg('Код выделен. Скопируй его вручную.');}));code.append(c);}
  else msgBanner(code,'Код показывается один раз','Статус восстановлен. Если код не был сохранён и команда ещё не запущена, отмени приглашение и создай новое.');
  ui.timer=$('p','','countdown');ui.timer.setAttribute('role','timer');b.append(ui.timer);clock();cancelCtl(footer(b));
 }
 function clock(){if(!ui.timer||!view)return;const ms=Math.max(0,view.expires_at-Date.now());ui.timer.textContent='Действует до '+dt(view.expires_at)+' · '+Math.floor(ms/60000)+':'+String(Math.floor(ms/1000)%60).padStart(2,'0');}
 function showDiag(b,d,tag){
  const panel=$('section',undefined,'local-facts');const heading=$('div',undefined,'section-head');heading.append($('div','01 / НА VPS','eyebrow'),$('h3','Локальная конфигурация'));panel.append(heading);b.append(panel);
  const facts=$('p',undefined,'hint');facts.append(document.createTextNode((d?.hostname||'Имя не передано')+' · Xray '+(d?.xray_version||'не найден')+' · агент '+(d?.agent_version||'неизвестно')));panel.append(facts);
  const use=field(panel,'Локальный inbound','select',tag,[['','Выбери inbound'],...(d?.candidates??[]).filter(c=>c.transport==='xhttp').map(c=>[c.tag,c.tag+' · '+(c.transport==='reality'?'RAW / REALITY':'XHTTP')+' · '+(c.listen||'адрес не определён')+(c.port?':'+c.port:'')])]).i;
  use.disabled=!d?.candidates.length;
  const pickNote=$('div');panel.append(pickNote);
  async function pick(selected,discard=false){if(busy)return;busy=true;root.inert=true;try{
   const payload={revision:view.revision,tag:selected,label:dirty?labels.trim():view.label};
   if(!discard && draft && draft.transport===d.candidates.find(c=>c.tag===selected)?.transport){
    const keep=Object.fromEntries(Object.entries(draft).filter(([k])=>originMap[k]!=='detected'));
    if(Object.keys(keep).length){keep.transport=draft.transport;payload.client=keep;payload.sources=Object.fromEntries(Object.keys(keep).map(k=>[k,originMap[k]??'manual']));}
   }
   view=await api('enrollments/'+view.id,'PATCH',payload);dirty=false;draw(true);
  }catch(e){use.value=view.tag;errMsg(e.message);}finally{root.inert=false;busy=false;validate();}}
  use.onchange=()=>{const selected=use.value;const newC=d.candidates.find(c=>c.tag===selected);
   if(selected!==view.tag && draft?.transport && newC?.transport!==draft.transport && Object.keys(draft).some(k=>originMap[k]!=='detected')){
    use.value=view.tag;pickNote.replaceChildren();msgBanner(pickNote,'У нового inbound другой транспорт','Имя сервера останется. Прежние внешние поля и изменённые JSON к этому транспорту не подходят.','warning');
    pickNote.append(btn('Сменить inbound и очистить внешние поля',()=>pick(selected,true)),btn('Оставить текущий',()=>pickNote.replaceChildren()));return;
   }
   void pick(selected);
  };
  ui.diag=$('div');panel.append(ui.diag);diagText();
 }
 function diagText(){if(!ui.diag||!view)return;const d=view.descriptor,c=d?.candidates.find(c=>c.tag===view.tag);ui.diag.replaceChildren();
  const ok=Boolean(d?.service_ok&&d?.api_ok&&c?.api_ok&&view.probe_at&&Date.now()-view.probe_at<90000);
  const line=$('span',ok?'Локальный API и inbound проверены':problems[view.problem]??'Ожидаем локальную проверку',ok?'proof good':'proof warn');ui.diag.append($('p',d?.candidates.length?'Агент найден · конфигурация обнаружена':'Агент найден · требуется диагностика','hint'),line);
  if(!ok&&d&&(!d.service_ok||!d.api_ok||c&&!c.api_ok)){
   const det=$('details');det.append($('summary','Как исправить на VPS'),$('p','Проверь активную службу и её конфиг. HandlerService должен слушать только 127.0.0.1 или ::1. После ручной правки проверь конфиг командой xray run -test -config <путь>. Перезапуск Xray выполняется отдельно, только по решению оператора. Повтори проверку установщиком.','hint'));ui.diag.append(det);if(release().capabilities?.deploy_vps)ui.diag.append(btn('План перенастройки VPS',()=>maintenance?.({sni:draft?.sni})));
  }
 }
 const labelsFor={address:'Публичный адрес',port:'Публичный порт',sni:'TLS / SNI',flow:'Flow',public_key:'Публичный ключ REALITY',short_id:'Short ID',path:'Внешний путь XHTTP',host:'Host XHTTP',mode:'Режим XHTTP',alpn:'ALPN',fingerprint:'Fingerprint',spider_x:'SpiderX',extra:'Дополнительные параметры XHTTP'};
 function review(){
  const b=header(3,'Проверить подключение','Сравни то, что работает на VPS, с тем, как к нему подключится клиент.');
  draft={...view.client};labels=view.label;originMap={...view.sources};draftVersion=view.revision;dirty=false;advanced=null;advancedText=null;
  showDiag(b,view.descriptor,view.tag);
  const panel=$('section',undefined,'external-facts');panel.append($('div','02 / ДЛЯ КЛИЕНТОВ','eyebrow'),$('h3','Внешнее подключение'),$('p','За Nginx или NAT у адреса, порта и пути могут быть другие значения. Локальные настройки здесь не подставляются.','hint'));b.append(panel);
  const name=field(panel,'Имя сервера','text',labels).i;name.maxLength=60;name.oninput=()=>{labels=name.value;mark();};
  const ext=$('div');panel.append(ext);
  importBox(ext,p=>{if(p.client.transport!=='xhttp')throw Error('unsupported_transport');draft={...p.client};originMap=Object.fromEntries(Object.keys(draft).map(k=>[k,'vless']));if(!labels&&p.label){labels=p.label;name.value=labels;}advanced=null;advancedText=null;paintFields();mark();});
  const section=$('div');ext.append(section);function mark(){dirty=true;editSeq++;if(ui.saved)ui.saved.textContent='Есть несохранённые изменения';if(ui.error)errMsg('');validate();}
  function paintFields(){
    section.replaceChildren();ui.inputs={};const c=view.descriptor?.candidates.find(v=>v.tag===view.tag);
    const transport=draft.transport??c?.transport;
    if(transport&&transport!=='xhttp'){section.append($('p','Этот inbound не соответствует стандарту XHTTP / TLS. Перенастрой VPS отдельно.','inline-error'));if(release().capabilities?.deploy_vps)section.append(btn('План перенастройки VPS',()=>maintenance?.({sni:draft?.sni})));return;}
    if(!transport){section.append($('p','Выбери локальный inbound выше или импортируй рабочую ссылку.','hint'));return;}
    draft.transport=transport;const r=transport==='reality';
    const title=$('div',r?'RAW / REALITY':'XHTTP / TLS','transport-pill');section.append(title);
    if(c&&c.transport!==transport){msgBanner(section,'Транспорт не совпадает','Выбери другой inbound или замени внешние параметры.','warning');if(release().capabilities?.deploy_vps)section.append(btn('План перенастройки VPS',()=>maintenance?.({sni:draft?.sni})));}
    const grid=$('div',undefined,'wizard-grid');section.append(grid);
    const details=$('details',undefined,'extra-options');details.append($('summary','Тонкие настройки транспорта'));const inner=$('div',undefined,'wizard-grid');details.append(inner);
    const basic=['address','port','sni',...(r?['public_key','short_id','flow']:['path'])],more=r?['fingerprint','spider_x']:['host','mode','alpn','fingerprint','extra'];
    if(!r && draft.flow===undefined){draft.flow='';originMap.flow=c?.flows.length===1?'detected':'manual';}
    for(const k of [...basic,...more]){
     const val=draft[k];let kind='text',opts=[],value=Array.isArray(val)?val.join(','):val&&typeof val==='object'?JSON.stringify(val):val??'';
     if(k==='flow'){kind='select';opts=[['','Выбери flow'],['@none','Без flow'],['xtls-rprx-vision','xtls-rprx-vision']];value=val===''?'@none':value;}
     if(k==='mode'){kind='select';opts=[['','По умолчанию'],...['auto','packet-up','stream-up','stream-one'].map(t=>[t,t])];}
     const f=field(basic.includes(k)?grid:inner,labelsFor[k],kind,value,opts);
     if(k==='port'){f.i.inputMode='numeric';f.i.placeholder='443';}if(k==='path'){f.i.placeholder='/путь';f.i.type='password';f.l.append(btn('Показать / скрыть путь',()=>{f.i.type=f.i.type==='password'?'text':'password'},'quiet'));};if(k==='address')f.i.placeholder='vpn.example.com';
     if(k==='short_id'&&val===undefined&&c?.short_ids.length===0)f.i.placeholder='Можно оставить пустым';
     if(k==='short_id'&&(!c?.short_ids.length||c.short_ids.includes(''))&&val===undefined){const empty=btn('Использовать пустой Short ID',()=>{draft.short_id='';originMap.short_id='manual';f.i.value='';f.hint.textContent='Вручную · пустой Short ID';empty.hidden=true;mark();},'quiet');f.l.append(empty);}
     if(k==='sni'||k==='short_id'){const values=k==='sni'?c?.snames:c?.short_ids;if(values?.length>1){const dl=$('datalist');dl.id='suggest-'+k;for(const v of values)dl.append(new Option(v));f.l.append(dl);f.i.setAttribute('list',dl.id);f.i.placeholder='Выбери или введи значение';}}
     f.hint.textContent=sourceNames[originMap[k]]??(basic.includes(k)?'Нужно уточнить':'Необязательно');
     f.i.oninput=()=>{const v=f.i.value;
      if(k==='port')draft[k]=v?Number(v):undefined;
      else if(k==='alpn')draft[k]=v?v.split(',').map(s=>s.trim()):undefined;
      else if(k==='flow')draft[k]=v==='@none'?'':v||undefined;
      else if(k==='extra'){try{draft[k]=v?JSON.parse(v):undefined;}catch{draft[k]=v;}}
      else draft[k]=k==='short_id'?v:v||undefined;
      if(draft[k]===undefined)delete draft[k];originMap[k]='manual';f.hint.textContent='Вручную';advanced=null;advancedText=null;mark();
     };ui.inputs[k]=f.i;
    }
    section.append(details);
    const preview=$('details',undefined,'extra-options');preview.append($('summary','Структурированные параметры клиента'),$('p','OneXray, Happ и прямые ссылки формируются из единой модели узла.','hint'));section.append(preview);

  }
  paintFields();ui.conflict=$('div');b.append(ui.conflict);const foot=footer(b);ui.native=$('p','','hint');ui.saved=$('p','','save-state');ui.saved.setAttribute('role','status');ui.block=$('p','','validation');ui.block.setAttribute('role','status');b.insertBefore(ui.native,foot);b.insertBefore(ui.block,foot);
  ui.save=btn('Сохранить черновик',()=>runSave(false));ui.approve=btn('Подключить',()=>runSave(true),'primary');foot.append(ui.save,ui.approve);b.append(ui.saved);cancelCtl(footer(b));validate();
 }
 function offerConflict(){
  if(!ui.conflict||!dirty||draftVersion===view.revision)return;
  ui.conflict.replaceChildren();const box=msgBanner(ui.conflict,'Заявка была обновлена','Твой ввод не потерян. Сравни изменения перед сохранением.','warning');
  const diff=$('details');diff.append($('summary','Сравнить с текущей версией'));
  const server={label:view.label,...view.client},mine={label:labels,...draft};let hits=0;
  for(const key of new Set([...Object.keys(server),...Object.keys(mine)]))if(JSON.stringify(server[key])!==JSON.stringify(mine[key])){hits++;diff.append($('p',(labelsFor[key]??(key==='label'?'Имя сервера':key))+': панель — '+(key==='path'?'скрыто':String(server[key]??'не задано'))+'; черновик — '+(key==='path'?'скрыто':String(mine[key]??'не задано'))));}
  if(!hits)diff.append($('p','Внешние поля совпадают. Изменилась локальная диагностика.'));box.append(diff);
  box.append(btn('Сохранить мой ввод как черновик',()=>{draftVersion=view.revision;ui.conflict.replaceChildren();void runSave(false);}),
    btn('Загрузить версию панели',()=>{dirty=false;draw(true);}));
 }
 function validate(){
  if(!ui.approve||!view)return;
  const c=view.descriptor?.candidates.find(c=>c.tag===view.tag);let reason='';
  if(!c)reason='Выбери локальный inbound.';
  else if(view.descriptor.issue&&view.descriptor.issue!=='flow_unknown')reason=problems[view.descriptor.issue]??'Нужна новая локальная диагностика.';
  else if(!view.descriptor.service_ok||!view.descriptor.api_ok||!c.api_ok||Date.now()-view.probe_at>=90000)reason='Для подключения нужна свежая проверка API на VPS.';
  else if(c.transport!=='xhttp')reason='Подключение допускается только через XHTTP / TLS.';
  else if(!labels?.trim())reason='Укажи имя сервера.';
  else if(c.transport!==draft.transport || c.flows.length&&!c.flows.includes(draft.flow))reason='Транспорт или flow не совпадает с выбранным inbound.';
  if(!reason&&c?.transport==='reality'&&((c.hints.public_key&&Object.hasOwn(draft,'public_key')&&draft.public_key!==c.hints.public_key)||(c.snames.length&&draft.sni&&!c.snames.includes(draft.sni.toLowerCase()))||(c.short_ids.length&&Object.hasOwn(draft,'short_id')&&!c.short_ids.some(s=>s.padEnd(16,'0')===draft.short_id.toLowerCase().padEnd(16,'0')))))reason='Ключ, SNI или Short ID не совпадает с локальной проверкой.';
  if(!reason){try{if(advanced?.invalid || !Object.hasOwn(draft,'flow') || (draft.transport==='reality'&&!Object.hasOwn(draft,'short_id')) || (draft.transport==='xhttp'&&!Object.hasOwn(draft,'path')))throw Error();normalizeClient(draft);}catch{reason='Проверь обязательные внешние параметры.';}}
  ui.block.textContent=reason||'Данные готовы к подтверждению.';ui.approve.disabled=Boolean(reason)||busy;
  ui.native.textContent=(!dirty && view.onexray && !view.native) || (advanced?.happ?.dns)?'Этот профиль нельзя представить в Happ Native. Используй подписку Happ JSON.':'';
 }
 async function runSave(approve){
  if(busy)return;const g=generation;try{
   busy=true;validate();ui.save.disabled=true;
   if(dirty){if(advanced?.invalid)throw Error('Клиентские JSON некорректны. Введённые данные сохранены в форме.');
    const payload={revision:draftVersion,label:labels.trim(),tag:view.tag,client:{...draft},sources:Object.fromEntries(Object.keys(draft).map(k=>[k,originMap[k]??'manual'])),...(advanced??{})};
    const seq=editSeq;const updated=await api('enrollments/'+view.id,'PATCH',payload);if(g!==generation)return;
    view=updated;draftVersion=view.revision;if(seq!==editSeq){throw Error('Форма изменилась во время сохранения. Сохрани последние изменения.');}
    dirty=false;ui.saved.textContent='Черновик сохранён.';
   }else ui.saved.textContent='Черновик сохранён.';
   if(approve){const updated=await api('enrollments/'+view.id+'/approve','POST',{revision:view.revision});if(g!==generation)return;view=updated;secret='';draw(true);void changed();}
  }catch(e){if(g===generation){errMsg(e.message);
    if(dirty){try{const current=await api('enrollments/'+view.id);if(g===generation&&current.revision!==draftVersion){view=current;offerConflict();}}catch{}}
   }}finally{busy=false;if(ui.save)ui.save.disabled=false;validate();}
 }
 function ending(s){
  const connected=s==='connected',approved=s==='approved';
  const b=header(3,connected?'Сервер подключён':approved?'Ожидает агента':s==='expired'?'Истёк срок приглашения':'Приглашение отменено',
    connected?'Штатный агент авторизован и отправил отчёт.':approved?'Узел создан. Заверши установку на VPS: повторный запуск использует тот же ключ.':'Этой заявкой больше нельзя активировать сервер.');
  if(connected||approved){
   const n=getState()?.nodes.find(n=>n.id===view.node_id);msgBanner(b,view.label||'Новый сервер',(view.tag||'')+' · '+statusLabel(s),connected?'success':'neutral');
   const group=$('div',undefined,'health-grid');b.append(group);
   for(const [l,v] of [['Агент',connected?'В сети':'Ожидаем первый отчёт'],['Локальный Xray',n?.api_ok===1?'Проверен агентом':n?.api_ok===0?'Ошибка проверки':'Нет свежих данных'],['Статистика',n?.stats_ok===1?'Доступна':n?.stats_ok===0?'Ошибка':'Нет данных']]){const e=$('div');e.append($('small',l),$('strong',v));group.append(e);}
   const foot=footer(b);if(connected)foot.append(btn('Назначить пользователя',()=>assign(view.node_id),'primary'));foot.append(btn('К карточке сервера',()=>navigate('#server/'+view.node_id)));
  }else footer(b).append(btn('Создать новое приглашение',()=>navigate('#connect-vps'),'primary'),btn('К серверам',()=>navigate('#servers')));
 }
 function draw(force=false){
  if(!view)return;const s=view.status,next=['issued'].includes(s)?'waiting':['pending','needs_input','ready'].includes(s)?'review':s;
  if(force||next!==phase){phase=next;if(next==='waiting')waiting();else if(next==='review')review();else ending(s);}
  else {clock();if(phase==='review'){diagText();validate();}}
 }
 async function poll(){
  if(!view||busy||polling||document.hidden||['expired','cancelled','connected'].includes(view.status))return;
  polling=true;const g=generation,old=view;
  try{
   const x=await api('enrollments/'+old.id);if(g!==generation||busy||x.id!==view?.id||x.revision<view.revision)return;
   view=x;if(ui.error?.dataset.network){errMsg('');delete ui.error.dataset.network;}if(x.status==='connected'&&old.status!=='connected'){void changed();}if(phase==='review'&&x.revision!==old.revision&&!dirty&&!root.querySelector('[data-editing="yes"]')&&!root.contains(document.activeElement)){draw(true);}
   else{draw();if(dirty&&x.revision!==draftVersion)offerConflict();}
  }catch{if(g===generation){errMsg('Нет связи с панелью. Данные в форме сохранены; проверка повторится.');ui.error.dataset.network='1';}}
  finally{if(g===generation)polling=false;}
 }
 async function sync(){
  const m=/^#connect-vps(?:\/([a-f0-9-]{36}))?$/.exec(location.hash);
  if(!m){if(route){reset();route='';view=null;secret='';secretID='';}root.hidden=true;return false;}
  if(route===location.hash){
   if(view?.status==='connected'){const n=getState()?.nodes.find(n=>n.id===view.node_id),next=JSON.stringify([n?.api_ok,n?.checked_at,n?.client_checked_at]);if(root.dataset.health!==next){root.dataset.health=next;draw(true);}}
   return true;
  }
  const fromNew=route==='#connect-vps';reset();route=location.hash;root.hidden=false;showList(false);
  if(!m[1]){secret='';secretID='';view=null;showNew();return true;}
  if(!fromNew||secretID!==m[1]){secret='';secretID='';}
  const g=generation;header(2,'Загрузка подключения','Восстанавливаем заявку…');
  try{const x=await api('enrollments/'+m[1]);if(g!==generation)return true;view=x;draw(true);timer=setInterval(()=>{clock();void poll();},1600);}
  catch(e){if(g===generation){errMsg(e.message);footer(ui.body).append(btn('Повторить',()=>{route='';void sync();}));}}
  return true;
 }
 return {sync,active:()=>/^#connect-vps(?:\/|$)/.test(location.hash),start:()=>navigate('#connect-vps'),open:id=>navigate('#connect-vps/'+id)};
}
