import {createHash} from 'node:crypto';
import {canonicalUrl,cloudflareVerdict,dnsPacket,quad9Verdict} from './reputation-core.mjs';
const CF='https://security.cloudflare-dns.com/dns-query';
const QUAD='https://dns.quad9.net/dns-query';
const FEED='https://phish.co.za/latest/phishing-links-ACTIVE.txt';
const MAX_BYTES=24*1024*1024, FEED_TTL=60*60*1000, FAILURE_TTL=5*60*1000;
let feedCache=null,feedInFlight=null,failedAt=0;
const requestOptions={redirect:'error',signal:undefined};
function options(accept,ms=5500){return {...requestOptions,headers:{Accept:accept},signal:AbortSignal.timeout(ms)};}
export async function checkCloudflare(host,fetcher=fetch){
 try{const u=new URL(CF);u.searchParams.set('name',host);u.searchParams.set('type','A');const r=await fetcher(u,options('application/dns-json'));if(!r.ok)return 'unavailable';return cloudflareVerdict(await r.json());}catch{return 'unavailable';}
}
export async function checkQuad9(host,fetcher=fetch){
 try{const u=new URL(QUAD);u.searchParams.set('dns',Buffer.from(dnsPacket(host)).toString('base64url'));const r=await fetcher(u,options('application/dns-message'));if(!r.ok)return 'unavailable';return quad9Verdict(await r.arrayBuffer(),host);}catch{return 'unavailable';}
}
export async function parseFeed(response){
 if(!response.ok||!response.body)throw new Error('feed response');
 const reader=response.body.getReader(),dec=new TextDecoder(),hashes=new Set();let bytes=0,carry='';
 function ingest(line){const c=canonicalUrl(line.trim());if(c&&/^https?:\/\//i.test(line.trim()))hashes.add(createHash('sha256').update(c.url).digest('hex'));}
 try{while(true){const {done,value}=await reader.read();if(done)break;bytes+=value.byteLength;if(bytes>MAX_BYTES)throw new Error('feed size');carry+=dec.decode(value,{stream:true});const lines=carry.split(/\r?\n/);carry=lines.pop();for(const line of lines)ingest(line);if(carry.length>32000)throw new Error('feed format');}carry+=dec.decode();if(carry)ingest(carry);if(hashes.size===0)throw new Error('empty feed');return hashes;}finally{reader.releaseLock();}
}
async function retrieveFeed(fetcher){
 const now=Date.now();if(feedCache&&now-feedCache.time<FEED_TTL)return feedCache;
 if(now-failedAt<FAILURE_TTL)throw new Error('feed cooldown');
 if(feedInFlight)return feedInFlight;
 feedInFlight=(async()=>{try{const headers={Accept:'text/plain','User-Agent':'ScamGuard/1.1 (privacy-first phishing checks)'};if(feedCache?.etag)headers['If-None-Match']=feedCache.etag;if(feedCache?.modified)headers['If-Modified-Since']=feedCache.modified;
 const r=await fetcher(FEED,{headers,redirect:'error',signal:AbortSignal.timeout(8500)});
 if(r.status===304&&feedCache){feedCache.time=Date.now();return feedCache;}
 const hashes=await parseFeed(r);feedCache={hashes,time:Date.now(),etag:r.headers.get('etag'),modified:r.headers.get('last-modified')};return feedCache;
 }catch(e){failedAt=Date.now();throw e;}finally{feedInFlight=null;}})();return feedInFlight;
}
export async function checkFeed(hashes,fetcher=fetch){
 try{const data=await retrieveFeed(fetcher);return {status:hashes.some(h=>data.hashes.has(h))?'matched':'notListed',matches:hashes.filter(h=>data.hashes.has(h)).length,checkedCount:hashes.length,fetchedAt:new Date(data.time).toISOString(),lastModified:data.modified||null};}
 catch{return {status:'unavailable',matches:0,checkedCount:0,fetchedAt:null,lastModified:null};}
}
export async function lookup({hosts,hashes},fetcher=fetch){
 const [domains,feed]=await Promise.all([Promise.all(hosts.map(async host=>{const [cloudflare,quad9]=await Promise.all([checkCloudflare(host,fetcher),checkQuad9(host,fetcher)]);return {host,cloudflare,quad9};})),checkFeed(hashes,fetcher)]);
 return {checkedAt:new Date().toISOString(),domains,feed};
}
