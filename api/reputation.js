import {validateRequest} from '../src/reputation-core.mjs';
import {lookup} from '../src/reputation-server.mjs';
// Lightweight per-instance rate guard; no request content or identifiers persisted.
const buckets=new Map();const WINDOW=60000,LIMIT=12;
export default async function handler(req,res){
 res.setHeader('Cache-Control','no-store');
 if(req.method!=='POST'){res.setHeader('Allow','POST');return res.status(405).json({error:'method'});}
 const origin=req.headers.origin,host=req.headers.host;
 if(origin){try{if(new URL(origin).host!==host)return res.status(403).json({error:'origin'});}catch{return res.status(403).json({error:'origin'});}}
 if(!String(req.headers['content-type']||'').startsWith('application/json')||Number(req.headers['content-length']||0)>4096)return res.status(400).json({error:'body'});
 let body=req.body;if(typeof body==='string'){try{body=JSON.parse(body);}catch{return res.status(400).json({error:'body'});}}
 const request=validateRequest(body);if(!request)return res.status(400).json({error:'invalid'});
 const now=Date.now(),ip=String(req.headers['x-forwarded-for']||'unknown').split(',')[0].trim().slice(0,80);
 for(const [k,v] of buckets)if(now-v.time>=WINDOW)buckets.delete(k);
 if(buckets.size>=1000&&!buckets.has(ip))return res.status(429).json({error:'rate'});
 const b=buckets.get(ip)||{time:now,count:0};if(b.count>=LIMIT)return res.status(429).json({error:'rate'});b.count++;buckets.set(ip,b);
 try{return res.status(200).json(await lookup(request));}catch{return res.status(503).json({error:'unavailable'});}
}
