// Offline, explainable warning-sign detector. No network requests or URL visits.
const RULES = [
  {id:'credentials', weight:35, pattern:/\b(?:password|passcode|otp|one.time (?:code|password)|verification code|pin number|card details|seed phrase|recovery phrase)\b|මුරපදය|රහස් අංකය|සත්‍යාපන කේතය|ඔටීපී/iu},
  {id:'urgency',weight:18,pattern:/\b(?:urgent|immediately|act now|within (?:\d+|one) (?:hour|minute|day)s?|final warning|last chance|expires today)\b|වහාම|හදිසි|අදම|අවසන් අවස්ථාව/iu},
  {id:'threat',weight:24,pattern:/\b(?:suspend(?:ed)?|blocked|account (?:closed|locked|restricted)|legal action|arrest|penalty|terminated)\b|ගිණුම අවහිර|අත්හිටුව|නීතිමය ක්‍රියාමාර්ග/iu},
  {id:'reward',weight:23,pattern:/\b(?:winner|won a|prize|lottery|claim your|free gift|guaranteed returns|double your money)\b|ත්‍යාගය|ලොතරැයි|ජයග්‍රහණය|නොමිලේ තෑගි/iu},
  {id:'payment',weight:25,pattern:/\b(?:gift cards?|crypto(?:currency)?|wire transfer|advance (?:fee|payment)|processing fee|pay(?:ment)? (?:a |the )?(?:fee|now)|deposit required)\b|මුදල් ගෙවන්න|ගෙවීමක්|පෙර ගෙවීම/iu},
  {id:'action',weight:14,pattern:/\b(?:click (?:here|the link)|verify (?:your|the) account|confirm (?:your|the) details|update (?:your|the) account|download (?:this|the) app|install (?:this|the))\b|මෙතන ක්ලික්|ගිණුම තහවුරු|තොරතුරු යාවත්කාලීන/iu},
  {id:'impersonation',weight:16,pattern:/\b(?:bank security|customer support|government grant|tax refund|delivery failed|parcel held|account security|police department)\b|බැංකු ආරක්ෂාව|රජයේ ආධාර|පාර්සලය/iu},
  {id:'secrecy',weight:18,pattern:/\b(?:do not tell|keep (?:this|it) secret|don't tell|do not contact|confidential transaction)\b|කාටවත් කියන්න එපා|රහසක්/iu},
  {id:'job',weight:22,pattern:/\b(?:guaranteed job|earn \d+|easy money|work from home.*(?:pay|deposit)|no experience.*(?:earn|salary))\b|රැකියාවක් සඳහා ගෙවන්න|පහසු මුදල්/iu}
];
export const ruleIds = RULES.map(r=>r.id);
export function normalizeText(value) { return String(value??'').normalize('NFKC').replace(/[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/gu,'').trim().slice(0,16000); }
function add(list,id,weight){if(!list.some(x=>x.id===id))list.push({id,weight});}
export function inspectUrl(value) {
 const raw=normalizeText(value).replace(/^hxxps?:/i,m=>m.toLowerCase().includes('s')?'https:':'http:').replace(/\[\.\]/g,'.');
 const flags=[];
 if(!raw || /\s/.test(raw)) return {valid:false,flags:[{id:'invalidUrl',weight:0}],host:''};
 let address=raw;
 if(!/^[a-z][a-z\d+.-]*:/i.test(address))address='https://'+address;
 let url;
 try{url=new URL(address);}catch{return {valid:false,flags:[{id:'invalidUrl',weight:0}],host:''};}
 if(!['http:','https:'].includes(url.protocol))return {valid:false,flags:[{id:'unsafeScheme',weight:40}],host:''};
 const h=url.hostname.toLowerCase();
 if(!h || (!h.includes('.')&&!h.includes(':')&&h!=='localhost'))return {valid:false,flags:[{id:'invalidUrl',weight:0}],host:''};
 if(url.protocol==='http:')add(flags,'unencrypted',15);
 if(url.username||url.password)add(flags,'userinfo',40);
 if(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)||h.startsWith('['))add(flags,'ipHost',20);
 if(h.includes('xn--'))add(flags,'encodedHost',16);
 if(['bit.ly','tinyurl.com','t.co','ow.ly','is.gd','cutt.ly','shorturl.at','rb.gy'].includes(h))add(flags,'shortLink',20);
 if(h.split('.').length>4)add(flags,'subdomains',10);
 if(h.length>65||raw.length>180)add(flags,'longLink',9);
 if(/\.(?:exe|msi|apk|scr|bat|cmd|dmg|pkg|zip)(?:$|\/)/i.test(url.pathname))add(flags,'download',24);
 if(/(?:login|verify|password|secure|wallet|account|payment|update|signin)/i.test(h+' '+url.pathname))add(flags,'loginLink',13);
 if(url.port && !['80','443'].includes(url.port))add(flags,'port',9);
 return {valid:true,flags,host:h};
}
export function extractLinks(value){
 const input=normalizeText(value).replace(/\[\.\]/g,'.');
 return [...new Set(input.match(/(?:https?:\/\/|hxxps?:\/\/|www\.)[^\s<>"'\u201c\u201d]+/giu)||[])].slice(0,12).map(x=>x.replace(/[).,;!?]+$/g,''));
}
export function analyze(value,kind='message'){
 const input=normalizeText(value); if(!input)throw new Error('empty');
 const flags=[];let hosts=[];let invalid=false;
 if(kind==='url'){const u=inspectUrl(input);u.flags.forEach(f=>add(flags,f.id,f.weight));hosts=u.host?[u.host]:[];invalid=!u.valid;}
 else {
  for(const r of RULES)if(r.pattern.test(input))add(flags,r.id,r.weight);
  const links=extractLinks(input);
  if(links.length)add(flags,'embeddedLink',8);
  for(const link of links){const u=inspectUrl(link);u.flags.forEach(f=>add(flags,f.id,f.weight));if(u.host)hosts.push(u.host);}
 }
 const base=flags.reduce((sum,f)=>sum+f.weight,0);
 // Qualitative index, not probability, no claim of maliciousness.
 const score=Math.min(100,base);
 return {kind,score,level:invalid?'unknown':score>=60?'high':score>=25?'caution':'low',flags,hosts:[...new Set(hosts)],invalid};
}
export function safeSummary(result){return {kind:result.kind,score:result.score,level:result.level,signals:result.flags.map(f=>f.id)};}
