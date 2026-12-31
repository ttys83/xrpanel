import {bundledGeoCatalog,type GeoCatalog} from './geodata';
import {readMode,readRules,type RoutingMode} from './routing';
import {HttpError} from './security';
import {uuidPattern} from './config';

export type MigrationRouteRow={id:string,name:string,rules:string,version:number,mode:RoutingMode};
export function checkMigrationRoutes(value:unknown,geo:GeoCatalog=bundledGeoCatalog){
 if(!Array.isArray(value)||new Set(value.map(v=>v?.id)).size!==value.length)throw new HttpError(400,'invalid_route_export');
 const rows:MigrationRouteRow[]=[],reports:Array<{id:string,name:string,status:'ready'|'blocked',issue?:string}>=[];
 for(const raw of value){
  if(!raw||typeof raw.id!=='string'||!uuidPattern.test(raw.id)||typeof raw.name!=='string'||typeof raw.rules!=='string'||!Number.isSafeInteger(raw.version)||raw.version<1)throw new HttpError(400,'invalid_route_export');
  const mode=readMode(raw.mode??'exclude'),row={id:raw.id,name:raw.name,rules:raw.rules,version:raw.version,mode};
  rows.push(row);
  try{
   readRules(JSON.parse(row.rules),geo,row.mode);
   reports.push({id:row.id,name:row.name,status:'ready'});
  }catch(e){reports.push({id:row.id,name:row.name,status:'blocked',issue:e instanceof HttpError?e.code:'invalid_route_set'});}
 }
 return {rows:rows.sort((a,b)=>a.id.localeCompare(b.id)),reports,ready:reports.every(r=>r.status==='ready')};
}
