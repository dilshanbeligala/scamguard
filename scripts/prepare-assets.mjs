import {mkdir,copyFile,readdir,rm} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import {resolve} from 'node:path';
const root=resolve('public/ocr');
await mkdir(root+'/core',{recursive:true});await mkdir(root+'/lang',{recursive:true});
await copyFile('node_modules/tesseract.js/dist/worker.min.js',root+'/worker.min.js');
await copyFile('node_modules/tesseract.js/dist/worker.min.js.LICENSE.txt',root+'/worker.min.js.LICENSE.txt');
for(const f of await readdir('node_modules/tesseract.js-core')){
 if(f.includes('lstm')||f==='LICENSE')await copyFile('node_modules/tesseract.js-core/'+f,root+'/core/'+f);
}
for(const lang of ['eng','sin'])await copyFile('node_modules/@tesseract.js-data/'+lang+'/4.0.0_best_int/'+lang+'.traineddata.gz',root+'/lang/'+lang+'.traineddata.gz');
await mkdir('.build-extension',{recursive:true});
for(const f of ['manifest.json','popup.html','popup.css','popup.mjs'])await copyFile('extension/'+f,'.build-extension/'+f);
await copyFile('src/engine.mjs','.build-extension/engine.mjs');
await rm('public/scamguard-extension.zip',{force:true});
execFileSync('zip',['-q','-r',resolve('public/scamguard-extension.zip'),'.'],{cwd:resolve('.build-extension')});
await rm('.build-extension',{recursive:true,force:true});
