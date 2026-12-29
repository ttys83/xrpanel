import { normalizeClient, uuidLike } from './client-model.js';
const reject=(code='invalid_vless')=>{throw new Error(code);};
const allowed=['type','security','sni','encryption','flow','fp','pbk','sid','spx','path','host','alpn','mode','extra','headerType','allowInsecure'];
function decode(s){try{return decodeURIComponent(s.replaceAll('+',' '));}catch{reject();}}
export function parseVless(raw){
  if(typeof raw!=='string'||raw.length>8192)reject();
  const s=raw.trim();
  if(/[\s\u0000-\u001f\u007f\\]/u.test(s)||/%(?![a-f\d]{2})/i.test(s))reject();
  const m=/^vless:\/\/([a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12})@(\[[a-f\d:.]+\]|[a-z\d.-]+):([0-9]{1,5})\?([^#]*)(?:#(.*))?$/i.exec(s);
  if(!m)reject();
  const q=Object.create(null);
  for(const part of m[4].split('&')){
    const i=part.indexOf('=');if(i<=0)reject();
    const k=decode(part.slice(0,i)),v=decode(part.slice(i+1));
    if(!allowed.includes(k))reject('unsupported_vless_option');
    if(uuidLike.test(v)||Object.hasOwn(q,k)&&q[k]!==v)reject();
    q[k]=v;
  }
  if(q.allowInsecure!==undefined&&!['0','false'].includes(q.allowInsecure))reject('unsafe_tls');
  if(q.encryption!==undefined&&q.encryption!=='none')reject('unsupported_vless_option');
  const r=['tcp','raw'].includes(q.type)&&q.security==='reality',x=q.type==='xhttp'&&q.security==='tls';
  if(!r&&!x)reject('unsupported_transport');
  if(r&&['path','host','mode','extra','alpn'].some(k=>k in q) || x&&['pbk','sid','spx','headerType'].some(k=>k in q) || q.headerType!==undefined&&q.headerType!=='none')reject('unsupported_vless_option');
  let extra;if(q.extra!==undefined){try{extra=JSON.parse(q.extra);}catch{reject('unsupported_vless_option');}}
  let label='';try{if(m[5]!==undefined)label=decodeURIComponent(m[5]);}catch{reject();}if(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(label)||uuidLike.test(label)||/vless:\/\//i.test(label))reject();
  const fields={transport:r?'reality':'xhttp',address:m[2],port:Number(m[3]),sni:q.sni,flow:q.flow??'',fingerprint:q.fp,...(r?{public_key:q.pbk,short_id:q.sid,spider_x:q.spx}:{path:q.path,host:q.host,mode:q.mode,alpn:q.alpn?.split(','),extra})};
  try{return {client:normalizeClient(Object.fromEntries(Object.entries(fields).filter(([,v])=>v!==undefined))),label:label.slice(0,60)};}catch{reject(q.extra!==undefined?'unsupported_vless_option':'invalid_vless');}
}
