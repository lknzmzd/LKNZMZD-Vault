const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const {webcrypto}=require('node:crypto');
const source=fs.readFileSync('public/vault.js','utf8');
const elements=new Map();
const context=vm.createContext({crypto:webcrypto,TextEncoder,TextDecoder,btoa,atob,document:{getElementById(id){if(!elements.has(id))elements.set(id,{addEventListener(){}});return elements.get(id);}},window:{addEventListener(){}},indexedDB:{open(){return {};}}});
vm.runInContext(source,context);
const evaluate=s=>vm.runInContext(s,context);
test('round trip, unique IV, wrong key and tampering rejection',async()=>{
 await evaluate(`(async()=>{globalThis.s=random(16);globalThis.k=await derive("test passphrase only",s);globalThis.a=await seal(k,s,"private note");globalThis.b=await seal(k,s,"private note");})()`);
 assert.notEqual(evaluate('a.iv'),evaluate('b.iv'));
 assert.equal(await evaluate('crypto.subtle.decrypt({name:"AES-GCM",iv:un(a.iv)},k,un(a.ciphertext)).then(x=>dec.decode(x))'),'private note');
 await assert.rejects(evaluate('(async()=>crypto.subtle.decrypt({name:"AES-GCM",iv:un(a.iv)},await derive("wrong passphrase",s),un(a.ciphertext)))()'));
 await assert.rejects(evaluate('(async()=>{const c=un(a.ciphertext);c[0]^=1;return crypto.subtle.decrypt({name:"AES-GCM",iv:un(a.iv)},k,c)})()'));
});
test('record schema rejects malformed and duplicate records',()=>{
 assert.equal(evaluate('parseRecords("[]").length'),0);
 assert.throws(()=>evaluate('parseRecords("{}")'));
 assert.throws(()=>evaluate('parseRecords("[{}]")'));
 assert.throws(()=>evaluate('parseRecords(JSON.stringify(Array(2).fill({id:"a",title:"t",category:"c",body:"b"})))'));
});

test('1 MiB payload survives encryption and JSON backup round trip',async()=>{
 const result=await evaluate(`(async()=>{const s=random(16),k=await derive("large payload test only",s),n="x".repeat(MAX_BYTES);const v=JSON.parse(JSON.stringify(await seal(k,s,n)));const restored=await derive("large payload test only",un(v.salt));return dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:un(v.iv)},restored,un(v.ciphertext)))===n;})()`);
 assert.equal(result,true);
});
test('legacy version one backup retains Unicode notes',async()=>{
 assert.equal(await evaluate(`(async()=>{const s=random(16),k=await derive("legacy test passphrase",s),v=await seal(k,s,"Azərbaycan 🔐");if(v.version!==1)throw Error("version");return dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:un(v.iv)},k,un(v.ciphertext)));})()`),'Azərbaycan 🔐');
});

test('encrypted multi-attachment record round trip',async()=>{
 const result=await evaluate(`(async()=>{const s=random(16),k=await derive("attachment regression passphrase",s);const file=b64(enc.encode("document contents 🔐"));const data=JSON.stringify([{id:"record-1",title:"Document",category:"Identity",body:"",attachments:[{name:"sample.txt",data:file}],favorite:true,expires:"2030-01-01",credentials:{username:"test",website:"example.org",password:"secret"},identity:{type:"Passport",holder:"Test",number:"123",issuer:"Office",issued:"2026-01-01"}}]);const v=await seal(k,s,data);v.version=2;const plain=dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:un(v.iv)},k,un(v.ciphertext)));const parsed=parseRecords(plain);return dec.decode(un(parsed[0].attachments[0].data));})()`);
 assert.equal(result,'document contents 🔐');
});
test('reject invalid attachment and credential structures',()=>{
 for(const bad of [
  {attachments:[{name:'bad',data:'not base64!'}]},
  {attachments:Array.from({length:21},()=>({name:'x',data:''}))},
  {credentials:{username:'x',website:'example.org'}},
  {identity:{type:'Passport'}},
  {expires:'not-a-date'}
 ]) {
  const record={id:'a',title:'t',category:'c',body:'b',...bad};
  assert.throws(()=>evaluate('parseRecords('+JSON.stringify(JSON.stringify([record]))+')'));
 }
});
test('generated passwords use allowed characters and requested length',()=>{
 const password=evaluate('generatePassword(48)');
 assert.equal(password.length,48);
 assert.match(password,/^[A-Za-z0-9!@#$%^&*_+=-]+$/);
});

test('clipboard cleanup only targets unchanged copied content',()=>{
 assert.equal(evaluate('canClearClipboard("copied-secret","copied-secret")'),true);
 assert.equal(evaluate('canClearClipboard("newer clipboard data","copied-secret")'),false);
});
test('encrypted backup payload verifies against in-memory records',async()=>{
 const ok=await evaluate(`(async()=>{const records=[{id:"one",title:"Important",category:"General",body:"🔐"}],s=random(16),k=await derive("backup verification test",s),v=await seal(k,s,JSON.stringify(records));v.version=2;const decrypted=dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:un(v.iv)},k,un(v.ciphertext)));return JSON.stringify(parseRecords(decrypted))===JSON.stringify(records);})()`);
 assert.equal(ok,true);
});

test('stale session aborts IndexedDB transaction before put',async()=>{
 const marker='const db=new Promise((resolve,reject)=>';
 const start=source.indexOf(marker);
 const end=source.indexOf('\nasync function store',start);
 assert.ok(start>=0&&end>start,'database declaration must be found');
 const modified=source.slice(0,start)+'const db=Promise.resolve(globalThis.__fakeDb);'+source.slice(end);
 let request,transaction,puts=0;
 const fakeDb={transaction(){
  transaction={oncomplete:null,onabort:null,onerror:null,objectStore(){
   return {get(){request={onsuccess:null,result:{ciphertext:'original'}};return request;},put(){puts++;}};
  },abort(){this.onabort?.();}};
  return transaction;
 }};
 const els=new Map();
 const sandbox=vm.createContext({
  __fakeDb:fakeDb,crypto:webcrypto,TextEncoder,TextDecoder,btoa,atob,
  document:{getElementById(id){if(!els.has(id))els.set(id,{addEventListener(){}});return els.get(id);}},
  window:{addEventListener(){}},indexedDB:{open(){return {};}}
 });
 vm.runInContext(modified,sandbox);
 vm.runInContext('epoch=7',sandbox);
 const pending=vm.runInContext('compareWrite("original",{ciphertext:"replacement"},7)',sandbox);
 await Promise.resolve();
 assert.ok(request?.onsuccess,'read callback registered');
 vm.runInContext('epoch=8',sandbox);
 request.onsuccess();
 await assert.rejects(pending,/Vault changed in another tab/);
 assert.equal(puts,0,'no write should be issued after lock');
});
