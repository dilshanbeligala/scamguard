// Educational multinomial Naive Bayes model trained on small, fictional phrases.
// Not calibrated, not a threat feed. Its category is advisory and never changes the risk index.
export const examples = {
  credentials: ['verify your account password login code','account verification otp confidential passcode','confirm banking credentials security login','ගිණුම තහවුරු මුරපදය රහස් අංකය','සත්‍යාපන කේතය එවන්න'],
  reward: ['prize lottery winner reward claim gift','you won a competition free reward','investment guaranteed returns double money','ලොතරැයි ත්‍යාගය ජයග්‍රහණය','නොමිලේ තෑගි ලබාගන්න'],
  payment: ['advance payment processing fee transfer money','deposit gift card cryptocurrency payment','parcel delivery fee payment invoice','මුදල් ගෙවන්න පෙර ගෙවීම','ගෙවීමක් මුදල්'],
  ordinary: ['hello meeting tomorrow lunch evening','family dinner weekend shopping list','project update call tomorrow morning','හෙට හමුවෙමු සුබ උදෑසනක්','අද දිවා ආහාරය']
};
const tokens=s=>String(s).normalize('NFKC').toLowerCase().match(/[\p{L}\p{M}\p{N}]+/gu)||[];
const vocab=new Set();const stats={};
for(const [label,docs] of Object.entries(examples)){let counts=new Map(),total=0;for(const d of docs)for(const t of tokens(d)){vocab.add(t);counts.set(t,(counts.get(t)||0)+1);total++;}stats[label]={counts,total};}
export function classifyText(s){const ts=tokens(s).filter(t=>vocab.has(t));if(ts.length<2)return null;const scores=Object.entries(stats).map(([label,{counts,total}])=>[label,ts.reduce((sum,t)=>sum+Math.log(((counts.get(t)||0)+1)/(total+vocab.size)),0)]).sort((a,b)=>b[1]-a[1]);return scores[0][1]-scores[1][1]>=0.5?scores[0][0]:null;}
