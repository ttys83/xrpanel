export type Client = {transport:'reality'|'xhttp';address:string;port:number;sni:string;flow:string;fingerprint?:string;public_key?:string;short_id?:string;spider_x?:string;path?:string;host?:string;mode?:string;alpn?:string[];extra?:Record<string,unknown>};
export const uuidLike: RegExp;
export function hostname(s:unknown):string;
export function keys(value:unknown,allowed:string[]):Record<string,unknown>;
export function normalizeClient(value:unknown):Client;
export function clientProfile(value:unknown):{onexray:Record<string,unknown>;happ:Record<string,unknown>};
export function inspectDraft(value:unknown):Client;
export type NodeClientPolicy = {
  tag?: string;
  dns?: {servers:string[]};
  inbounds?: Record<string,unknown>[];
  routing?: {rules?:never[];domainStrategy?:'AsIs'|'IPIfNonMatch'|'IPOnDemand'};
};
export type NodeModel = {version:1;transport:'xhttp';address:string;port:number;sni:string;path:string;host?:string;mode?:string;alpn?:string[];fingerprint?:string;extra?:Record<string,string|number|boolean>;clients?:Partial<Record<'onexray'|'happ',NodeClientPolicy>>};
export function normalizeNodeModel(value:unknown):NodeModel;
