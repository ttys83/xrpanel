export function trafficAmount(bytes,status='complete') {
  if (typeof bytes==='string'&&/^\d+$/.test(bytes))bytes=Number(bytes);
  if (status==='no_data'||bytes==null||!Number.isFinite(bytes)||bytes<0) return 'Нет данных';
  let n=bytes,i=0; const unit=['Б','КиБ','МиБ','ГиБ','ТиБ','ПиБ'];
  while(n>=1024&&i<unit.length-1){n/=1024;i++;}
  return (status==='partial'?'≈ ':'')+new Intl.NumberFormat('ru',{maximumFractionDigits:i?1:0}).format(n)+' '+unit[i];
}
export function contactState(last,now=Date.now()) {
  if(!last)return {kind:'no_data',label:'Нет данных'};
  const age=Math.max(0,now-last), seconds=Math.floor(age/1000);
  const elapsed=seconds<60?seconds+' с':seconds<3600?Math.floor(seconds/60)+' мин':seconds<86400?Math.floor(seconds/3600)+' ч':Math.floor(seconds/86400)+' дн.';
  return {kind:age<=60000?'ready':age<=120000?'pending':'error',label:(age<=60000?'Свежий':age<=120000?'Задержка':'Нет связи')+' · '+elapsed};
}
export function periodBounds(key,now=Date.now()){
  const d=new Date(now), day=Date.UTC(d.getUTCFullYear(),d.getUTCMonth(),d.getUTCDate());
  switch(key){case 'today':return [day,now];case 'yesterday':return [day-86400000,day];case '24h':return [now-86400000,now];case '7d':return [now-7*86400000,now];case 'month':return [Date.UTC(d.getUTCFullYear(),d.getUTCMonth(),1),now];default:return [now-30*86400000,now];}
}
export function chartBuckets(rows,from,to,granularity,nodeCount=1) {
 const unit=granularity==='hour'?3600000:86400000, groups=new Map();
 // Protect the browser for extremely broad administrative history ranges.
 // Full numerical series remains available in the table; chart is bounded.
 const end=Math.ceil(to/unit)*unit,first=Math.max(Math.floor(from/unit)*unit,end-unit*4000);
 for(let t=first;t<end;t+=unit)groups.set(t,{upload:0,download:0,count:0,partial:false});
 for(const r of rows){
   const b=groups.get(r.bucket);if(!b)continue;
   if(r.status!=='complete')b.partial=true;
   if(r.status!=='no_data'&&r.upload!=null&&r.download!=null){b.count++;b.upload+=Number(r.upload);b.download+=Number(r.download);}
 }
 return [...groups].map(([bucket,b])=>({bucket,upload:b.count?b.upload:null,download:b.count?b.download:null,status:!b.count?'no_data':b.partial||b.count<nodeCount?'partial':'complete'}));
}
export function localHealth(server,now=Date.now()){
 if(server.checked_at==null||server.api_ok==null)return ['Нет данных',''];
 if(now-server.checked_at>120000)return ['Устарела','pending'];
 const indicators=[server.api_ok,server.tls_ok,server.dns_ok,server.local_transport_ok,server.profile_match];
 if(indicators.some(v=>v===0||v===false)||(server.cert_expires_at!=null&&server.cert_expires_at<=now))return ['Ошибка','error'];
 if(indicators.every(v=>v===1||v===true)&&server.cert_expires_at!=null)return ['Успешна','ready'];
 return ['API OK · нет данных','pending'];
}
