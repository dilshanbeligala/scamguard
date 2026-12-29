import {candidates} from './reputation-core.mjs';
export {candidates};
export async function lookupReputation(text,kind,fetcher=fetch){
 const c=candidates(text,kind);if(!c.hosts.length)return {status:'noLinks'};
 const hashes=await Promise.all(c.urls.map(async ({url})=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(url))),b=>b.toString(16).padStart(2,'0')).join('')));
 const res=await fetcher('/api/reputation',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({hosts:c.hosts,hashes}),cache:'no-store',signal:AbortSignal.timeout(16000)});
 if(!res.ok)throw new Error('unavailable');
 const data=await res.json();
 if(!Array.isArray(data.domains)||!data.feed||!data.checkedAt)throw new Error('unavailable');
 return {...data,limited:c.limited};
}
