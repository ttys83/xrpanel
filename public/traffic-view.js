import {trafficAmount,periodBounds,chartBuckets} from './ui-format.js';
const $=(tag,text,cl)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cl)e.className=cl;return e;};
const control=(host,label,kind)=>{const w=$('label',label),e=$(kind);e.setAttribute('aria-label',label);w.append(e);host.append(w);return e;};
const periodNames=[['today','Сегодня'],['yesterday','Вчера'],['24h','Последние 24 часа'],['7d','Последние 7 дней'],['30d','Последние 30 дней'],['month','Текущий месяц'],['custom','Произвольный период']];
const stamp=v=>new Date(v).toISOString().slice(0,10);
const time=new Intl.DateTimeFormat('ru',{dateStyle:'short',timeStyle:'short',timeZone:'UTC'});
const statusName=v=>v==='partial'?'По доступным данным':v==='complete'?'Измерено':'Нет данных';
function row(parent,values,heading=false){
  const r=$('tr');for(const v of values){const c=$(heading?'th':'td',String(v??'—'));if(heading)c.scope='col';r.append(c);}parent.append(r);
}
function table(container,headers,rows,empty){
  if(!rows.length){container.append($('p',empty,'empty'));return;}
  const wrap=$('div',undefined,'table-wrap'),t=$('table');const h=$('thead'),b=$('tbody');row(h,headers,true);for(const r of rows)row(b,r);t.append(h,b);wrap.append(t);container.append(wrap);
}
function metric(parent,label,data){
 const el=$('div',undefined,'metric');el.append($('span',label),$('strong','↑ '+trafficAmount(data?.upload,data?.status)),$('strong','↓ '+trafficAmount(data?.download,data?.status)),$('small',statusName(data?.status)));parent.append(el);
}
function chart(container,response,gran,nodeCount){
  const first=response.bucket_from??Math.floor(response.from/(gran==='hour'?3600000:86400000))*(gran==='hour'?3600000:86400000);
  const last=response.bucket_to??Math.ceil(response.to/(gran==='hour'?3600000:86400000))*(gran==='hour'?3600000:86400000);
  const data=chartBuckets(response.series??[],first,last,gran,nodeCount);
  if(!data.length)return;
  const graph=$('div',undefined,'traffic-chart');graph.setAttribute('role','img');graph.setAttribute('aria-label','Столбчатый график Upload и Download по '+(gran==='hour'?'часам':'дням')+'. Точные значения в таблице ниже.');
  const max=Math.max(1,...data.flatMap(x=>[x.download??0,x.upload??0]));
  for(const a of data){
    const c=$('div',undefined,'traffic-bar-pair '+a.status);c.title=time.format(a.bucket)+' UTC: '+trafficAmount(a.upload,a.status)+' / '+trafficAmount(a.download,a.status);
    if(a.status==='no_data'){c.textContent='·';}else for(const [name,b] of [['up',a.upload],['down',a.download]]){const bar=$('i',undefined,name);bar.style.height=(100*b/max)+'%';c.append(bar);}
    graph.append(c);
  }
  container.append($('p','↑ Upload · ↓ Download · штриховка — неполные данные; точка — нет данных','hint'),graph);
}
export function trafficView(host,api,user){
  host.replaceChildren();
  const toolbar=$('div',undefined,'traffic-toolbar');
  const period=control(toolbar,'Период (UTC)','select');periodNames.forEach(([v,l])=>period.add(new Option(l,v)));period.value='30d';
  const server=control(toolbar,'VPS','select');server.add(new Option('Все VPS',''));
  const detail=control(toolbar,'Детализация','select');detail.add(new Option('По дням','day'));detail.add(new Option('По часам (до 90 дней)','hour'));
  const custom=$('div',undefined,'traffic-custom');const from=control(custom,'Начало (UTC)','input'),to=control(custom,'Конец (UTC, включительно)','input');from.type=to.type='date';from.value=stamp(Date.now()-29*86400000);to.value=stamp(Date.now());custom.hidden=true;
  const notice=$('p','','hint');notice.setAttribute('role','status');const content=$('section');host.append(toolbar,custom,notice,content);
  let request=0;
  async function load(){
    const seq=++request;custom.hidden=period.value!=='custom';let bounds;
    if(period.value==='custom'){bounds=[Date.parse(from.value+'T00:00:00Z'),Math.min(Date.now(),Date.parse(to.value+'T00:00:00Z')+86400000)];}else bounds=periodBounds(period.value);
    const [start,end]=bounds;
    if(!Number.isFinite(start)||!Number.isFinite(end)||start>=end){notice.textContent='Проверь даты периода.';content.replaceChildren();return;}
    notice.textContent='Загрузка…';content.replaceChildren();
    const effective=detail.value==='hour'&&start<Date.now()-90*86400000?'day':detail.value;
    if(detail.value==='hour'&&effective==='day')detail.value='day';
    const query=new URLSearchParams({from:String(start),to:String(end),granularity:effective});if(server.value)query.set('node_id',server.value);
    try {
      const o=await api('users/'+user.id+'/traffic?'+query);
      if(seq!==request||!host.isConnected)return;
      const selected=server.value, known=new Map([...server.options].filter(x=>x.value).map(x=>[x.value,x.textContent]));
      for(const n of o.nodes??[])known.set(n.node_id??n.id,n.label??n.name??n.node_id??n.id);
      server.replaceChildren(new Option('Все VPS',''));for(const [id,label] of known)if(id)server.add(new Option(label,id));server.value=selected;
      const boundsText=o.bucket_from!==undefined&&o.bucket_to!==undefined?' Интервалы: '+time.format(o.bucket_from)+' — '+time.format(o.bucket_to)+' UTC.':'';notice.textContent='UTC · Почасовая история — 90 дней; график до 4000 последних интервалов. '+boundsText+(o.total?.status==='partial'?' Есть неполное покрытие или округление границ; показаны замеры по доступным интервалам.':'');
      const cards=$('div',undefined,'metrics');metric(cards,'За выбранный период',o.total);metric(cards,'За всё время',o.lifetime);content.append(cards);
      content.append($('h3','По VPS'));table(content,['VPS','Upload','Download','Состояние'],(o.nodes??[]).map(n=>[n.label??n.name??n.node_id,trafficAmount(n.upload,n.status),trafficAmount(n.download,n.status),statusName(n.status)]),'За этот период данных нет.');
      content.append($('h3','История'));
      chart(content,o,o.granularity??effective,server.value?1:Math.max(1,o.nodes?.length??0));
      table(content,['Время UTC','VPS','Upload','Download','Состояние'],(o.series??[]).map(n=>[time.format(n.bucket),known.get(n.node_id)??n.node_id,trafficAmount(n.upload,n.status),trafficAmount(n.download,n.status),statusName(n.status)]),'Замеров пока нет.');
    }catch(e){if(seq===request&&host.isConnected)notice.textContent=e.message;}
  }
  period.onchange=server.onchange=detail.onchange=from.onchange=to.onchange=()=>void load();void load();
}
