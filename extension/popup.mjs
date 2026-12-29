import {analyze} from './engine.mjs';
const input=document.querySelector('#input'),kind=document.querySelector('#kind'),out=document.querySelector('#result');
function run(){try{const r=analyze(input.value,kind.value);out.textContent=(r.level==='unknown'?'Unable to inspect':r.level==='high'?'High warning signs':r.level==='caution'?'Use caution':'Few observed warning signs')+' · '+r.score+'/100\n'+r.flags.map(f=>f.id.replace(/([A-Z])/g,' $1').toLowerCase()).join(', ')+'\nVerify independently. Never enter or share credentials.';}catch{out.textContent='Enter a message or URL.';}}
document.querySelector('#check').onclick=run;
document.querySelector('#tab').onclick=async()=>{try{const [tab]=await chrome.tabs.query({active:true,currentWindow:true});if(!tab?.url)throw Error();input.value=tab.url;kind.value='url';run();}catch{out.textContent='Cannot inspect this tab. Paste the URL instead.';}};
