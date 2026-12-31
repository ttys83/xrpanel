import bundled from './geodata.json';
import {HttpError} from './security';
export type GeoKind='geosite'|'geoip';
export interface GeoAsset {url:string;sha256:string;categories:string[]}
export interface GeoCatalog {version:string;geosite:GeoAsset;geoip:GeoAsset;activated_at?:number}
export const bundledGeoCatalog:GeoCatalog=bundled;
const invalid=()=>new HttpError(400,'invalid_geodata_manifest');
function object(input:unknown,keys:string[]) {
  if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(k=>!keys.includes(k)))throw invalid();
  return input as Record<string,unknown>;
}
function asset(input:unknown,version:string,kind:GeoKind):GeoAsset{
  const a=object(input,['url','sha256','categories']);
  // Only release URLs with an exact immutable version (never latest), from
  // the source or the panel's own verified mirror. Activation has a separate
  // authenticated verification gate; schema validation alone is not trust.
  if(typeof a.url!=='string'||![
    'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/'+version+'/'+kind+'.dat',
    'https://github.com/ttys83/xrpanel/releases/download/geodata-'+version+'/'+kind+'.dat',
  ].includes(a.url))throw invalid();
  if(typeof a.sha256!=='string'||!/^[a-f0-9]{64}$/.test(a.sha256))throw invalid();
  if(!Array.isArray(a.categories)||!a.categories.length||a.categories.length>10000||a.categories.some(c=>typeof c!=='string'||c.length>100||!/^[a-z0-9][a-z0-9_.!-]*$/.test(c))||new Set(a.categories).size!==a.categories.length)throw invalid();
  return {url:a.url,sha256:a.sha256,categories:[...a.categories].sort()};
}
export function validateGeoCatalog(input:unknown):GeoCatalog {
  const d=object(input,['version','geosite','geoip','activated_at']);
  if(typeof d.version!=='string'||!/^\d{12}$/.test(d.version))throw invalid();
  if(d.activated_at!==undefined&&(!Number.isSafeInteger(d.activated_at)||Number(d.activated_at)<0))throw invalid();
  return {version:d.version,geosite:asset(d.geosite,d.version,'geosite'),geoip:asset(d.geoip,d.version,'geoip'),
    ...(typeof d.activated_at==='number'?{activated_at:d.activated_at}:{})};
}
export function assertGeoCategories(catalog:GeoCatalog,sets:Array<{geosite:string[];geoip:string[]}>){
  for(const kind of ['geosite','geoip'] as const){
    const allowed=new Set(catalog[kind].categories);
    if(sets.some(set=>set[kind].some(code=>!allowed.has(code))))throw new HttpError(409,'geodata_category_in_use');
  }
}

// Full DAT validation is intentionally a separate operation. It is not run
// while serving subscriptions. The offline Python verifier uses the same
// protobuf structure and can additionally test against a real Xray binary.
type Field={number:number;wire:number;value:number|null|Uint8Array};
function malformed():never{throw new HttpError(400,'invalid_geodata_dat');}
function* protobuf(bytes:Uint8Array):Generator<Field>{
  let p=0;
  function varint():number|null {
    let n=0,m=1,overflow=false;
    for(let i=0;i<10;i++){
      if(p>=bytes.length)malformed();
      const b=bytes[p++];
      if(i===9&&b>1)malformed();
      if(!overflow){n+=(b&127)*m;if(!Number.isSafeInteger(n))overflow=true;}
      if(b<128)return overflow?null:n;
      m*=128;
    }
    return malformed();
  }
  while(p<bytes.length){
    const tag=varint();if(tag===null||tag<8||Math.floor(tag/8)>536870911)malformed();
    const number=Math.floor(tag/8),wire=tag%8;
    let value:Field['value'];
    if(wire===0)value=varint();
    else if(wire===2||wire===1||wire===5){
      const size=wire===2?varint():wire===1?8:4;
      if(size===null||size>bytes.length-p)malformed();
      value=bytes.subarray(p,p+size);p+=size;
    }else return malformed();
    yield {number,wire,value};
  }
}
function one(values:Field[],n:number,wire:number):Field['value']|undefined {
  const found=values.filter(f=>f.number===n);
  if(found.length>1||found[0]&&found[0].wire!==wire)malformed();
  return found[0]?.value;
}
const utf8Strict=new TextDecoder('utf-8',{fatal:true});
function str(value:Field['value']|undefined):string{
  if(!(value instanceof Uint8Array)||!value.length)malformed();
  try{return utf8Strict.decode(value);}
  catch{return malformed();}
}
function domainRecord(bytes:Uint8Array){
  const values=[...protobuf(bytes)],rawKind=one(values,1,0),kind=rawKind===undefined?0:rawKind;
  if(typeof kind!=='number'||kind<0||kind>3)malformed();
  str(one(values,2,2));
  for(const f of values)if(f.number===3){
    if(f.wire!==2||!(f.value instanceof Uint8Array))malformed();
    const attrs=[...protobuf(f.value)];str(one(attrs,1,2));one(attrs,2,0);one(attrs,3,0);
  }
}
function cidrRecord(bytes:Uint8Array){
  const values=[...protobuf(bytes)];
  const ip=one(values,1,2),prefix=one(values,2,0);
  if(!(ip instanceof Uint8Array)||![4,16].includes(ip.length)||
      prefix!==undefined&&(typeof prefix!=='number'||prefix>ip.length*8))malformed();
}
export function inspectGeoDat(data:Uint8Array,kind:GeoKind):string[]{
  if(kind!=='geoip'&&kind!=='geosite'||data.length>32*1024*1024)malformed();
  const categories=new Set<string>();
  for(const entry of protobuf(data)){
    if(entry.number!==1||entry.wire!==2||!(entry.value instanceof Uint8Array))malformed();
    let code:string|undefined,reverseSeen=false;
    // Large categories may contain hundreds of thousands of records. Walk
    // them as a stream rather than allocating an array of all nested fields.
    for(const f of protobuf(entry.value)){
      if(f.number===1){
        if(code!==undefined||f.wire!==2)malformed();
        const rawCode=str(f.value);
        if(!/^[A-Za-z0-9][A-Za-z0-9_.!-]{0,99}$/.test(rawCode))malformed();
        code=rawCode.toLowerCase();
      }else if(f.number===2){
        if(f.wire!==2||!(f.value instanceof Uint8Array))malformed();
        if(kind==='geoip')cidrRecord(f.value);else domainRecord(f.value);
      }else if(kind==='geoip'&&f.number===3){
        if(reverseSeen||f.wire!==0)malformed();reverseSeen=true;
      }
    }
    if(!code||categories.has(code))malformed();
    categories.add(code);
  }
  if(!categories.size||categories.size>10000)malformed();
  return [...categories].sort();
}
export async function verifyGeoAssetBytes(data:Uint8Array,kind:GeoKind,expected:string){
  const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',data)),b=>b.toString(16).padStart(2,'0')).join('');
  if(expected!==digest)throw new HttpError(400,'geodata_checksum_mismatch');
  return inspectGeoDat(data,kind);
}
