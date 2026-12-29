// Shared validation and canonicalization; never visit any submitted address.
import { extractLinks, normalizeText } from './engine.mjs';
export const MAX_HOSTS=3, MAX_URLS=5;
export function publicHost(value){
 if(typeof value!=='string'||value.length>253)return null;
 const h=value.toLowerCase().replace(/\.$/,'');
 if(!h.includes('.')||!h.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)))return null;
 const last=h.split('.').at(-1);
 if(!/[a-z]/.test(last)||['localhost','local','internal','lan','home','test','invalid','example','onion','arpa'].includes(last))return null;
 return h;
}
export function canonicalUrl(input){
 let raw=normalizeText(input).replace(/^hxxps?:/i,m=>m.toLowerCase().includes('s')?'https:':'http:').replace(/\[\.\]/g,'.');
 if(!raw||/\s/.test(raw))return null;
 if(!/^[a-z][a-z\d+.-]*:/i.test(raw))raw='https://'+raw;
 try{const u=new URL(raw);if(!['http:','https:'].includes(u.protocol)||!publicHost(u.hostname)||u.username||u.password)return null;u.hash='';return {url:u.href,host:publicHost(u.hostname)};}catch{return null;}
}
export function candidates(text,kind){
 const raw=kind==='url'?[text]:extractLinks(text);
 const all=[];for(const v of raw){const c=canonicalUrl(v);if(c&&!all.some(x=>x.url===c.url))all.push(c);}
 const hosts=[...new Set(all.map(x=>x.host))].slice(0,MAX_HOSTS);
 const urls=all.filter(x=>hosts.includes(x.host)).slice(0,MAX_URLS);
 return {hosts,urls,limited:urls.length<all.length};
}
export function validateRequest(body){
 if(!body||!Array.isArray(body.hosts)||!Array.isArray(body.hashes)||body.hosts.length<1||body.hosts.length>MAX_HOSTS||body.hashes.length<1||body.hashes.length>MAX_URLS)return null;
 if(body.hosts.some(h=>publicHost(h)!==h)||body.hashes.some(h=>typeof h!=='string'||!/^([0-9a-f]{64})$/.test(h)))return null;
 return {hosts:[...new Set(body.hosts)],hashes:[...new Set(body.hashes)]};
}
export function cloudflareVerdict(json){
 if(!json||!Number.isInteger(json.Status))return 'unavailable';
 if(json.Status!==0)return 'unknown';
 if(!Array.isArray(json.Answer))return 'unknown';
 const a=json.Answer.filter(r=>r.type===1).map(r=>r.data);
 if(a.includes('0.0.0.0'))return 'blocked';
 return a.some(ip=>typeof ip==='string'&&/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip))?'notListed':'unknown';
}
export function dnsPacket(host){
 if(publicHost(host)!==host)throw new Error('invalid domain');
 const bytes=[0,0,1,0,0,1,0,0,0,0,0,0];
 for(const label of host.split('.'))bytes.push(label.length,...Array.from(label,c=>c.charCodeAt(0)));
 bytes.push(0,0,1,0,1);return Uint8Array.from(bytes);
}
export function quad9Verdict(buffer,host){
 try{
 const bytes=new Uint8Array(buffer),v=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
 if(bytes.length<17||v.getUint16(0)!==0||!(bytes[2]&128)||(bytes[2]&2)||v.getUint16(4)!==1)return 'unavailable';
 let offset=12,labels=[];while(bytes[offset]){const n=bytes[offset++];if(n>63||offset+n>bytes.length)return 'unavailable';labels.push(String.fromCharCode(...bytes.slice(offset,offset+n)));offset+=n;}
 if(labels.join('.').toLowerCase()!==host||offset+5>bytes.length||v.getUint16(offset+1)!==1||v.getUint16(offset+3)!==1)return 'unavailable';
 const code=bytes[3]&15,authority=v.getUint16(8),answers=v.getUint16(6);
 if(code===3)return authority===0?'blocked':'unknown';
 if(code!==0)return 'unknown';
 return answers>0?'notListed':'unknown';
 }catch{return 'unavailable';}
}
