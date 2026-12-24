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
