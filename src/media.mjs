import jsQR from 'jsqr';
export async function decodeQr(file){
 const bitmap=await createImageBitmap(file);
 try{const scale=Math.min(1,1600/Math.max(bitmap.width,bitmap.height));const canvas=document.createElement('canvas');canvas.width=Math.max(1,Math.round(bitmap.width*scale));canvas.height=Math.max(1,Math.round(bitmap.height*scale));const ctx=canvas.getContext('2d',{willReadFrequently:true});ctx.drawImage(bitmap,0,0,canvas.width,canvas.height);const {data}=ctx.getImageData(0,0,canvas.width,canvas.height);const result=jsQR(data,canvas.width,canvas.height,{inversionAttempts:'attemptBoth'});if(!result)throw new Error('noQr');return result.data;}finally{bitmap.close();}
}
export async function recognizeImage(file,lang,onProgress){
 const {createWorker}=await import('tesseract.js');
 const root=location.origin+'/ocr';
 const worker=await createWorker(lang==='si'?'sin+eng':'eng',1,{workerPath:root+'/worker.min.js',corePath:root+'/core',langPath:root+'/lang',workerBlobURL:false,logger:m=>onProgress(m.progress||0,m.status),errorHandler:()=>{}});
 try {const result=await worker.recognize(file);const text=result.data.text.trim();if(!text)throw new Error('noText');return text;}finally{await worker.terminate();}
}
