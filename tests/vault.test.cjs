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
