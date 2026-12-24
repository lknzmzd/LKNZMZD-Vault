"use strict";
const $=id=>document.getElementById(id);
let key=null,salt=null,timer=null,busy=false,epoch=0,revision=null;
const enc=new TextEncoder(),dec=new TextDecoder();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const un=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const random=n=>crypto.getRandomValues(new Uint8Array(n));
const status=s=>$("status").textContent=s;
const db=new Promise((resolve,reject)=>{const r=indexedDB.open("lknzmzd-vault",1);r.onupgradeneeded=()=>r.result.createObjectStore("vault");r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);});
async function store(value){const d=await db;return new Promise((resolve,reject)=>{const t=d.transaction("vault",value===undefined?"readonly":"readwrite");const s=t.objectStore("vault");const r=value===undefined?s.get("notes"):s.put(value,"notes");t.oncomplete=()=>resolve(r.result);t.onerror=()=>reject(t.error);t.onabort=()=>reject(t.error);});}
async function derive(p,s){const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveKey"]);return crypto.subtle.deriveKey({name:"PBKDF2",salt:s,iterations:600000,hash:"SHA-256"},k,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);}
async function seal(k,s,n){const iv=random(12);const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},k,enc.encode(n));return {version:1,salt:b64(s),iv:b64(iv),ciphertext:b64(ct)};}
function lock(){epoch++;revision=null;clearTimeout(timer);key=null;salt=null;$("notes").value="";$("pass").value="";$("vault").hidden=true;$("gate").hidden=false;status("Locked. Unsaved changes discarded.");}
function touch(){clearTimeout(timer);if(key)timer=setTimeout(lock,300000);}
async function run(fn){if(busy)return;busy=true;try{await fn();}catch(e){status(e.message==="Vault changed in another tab"?"Vault changed in another tab. Export unsaved text manually if needed, then lock and reopen.":"Operation failed. Check passphrase or browser storage.");}finally{busy=false;}}
$("unlock").onclick=()=>run(async()=>{const generation=epoch;const p=$("pass").value;$("pass").value="";if(p.length<12){status("Use at least 12 characters.");return;}let v=await store();const s=v?un(v.salt):random(16);const k=await derive(p,s);let n="";if(v){if(v.version!==1)throw Error("version");n=dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:un(v.iv)},k,un(v.ciphertext)));}else {const initial=await seal(k,s,"");await compareWrite(undefined,initial);v=initial;}if(generation!==epoch)return;key=k;salt=s;revision=v.ciphertext;$("notes").value=n;$("gate").hidden=true;$("vault").hidden=false;status("Unlocked");touch();});
$("save").onclick=()=>run(async()=>{if(!key)return;const n=$("notes").value;if(enc.encode(n).length>24000){status("Notes limited to 24 KB in this prototype.");return;}const expected=revision;const next=await seal(key,salt,n);await compareWrite(expected,next);if(key)revision=next.ciphertext;if(key){status("Encrypted and saved");touch();}});
$("lock").onclick=lock;
$("backup").onclick=()=>run(async()=>{if(!key)return;const v=await store();if(!key||!v)return;const url=URL.createObjectURL(new Blob([JSON.stringify(v)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="vault-encrypted.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);status("Exported last saved encrypted notes. Keep the backup and its passphrase separately.");});
$("notes").addEventListener("input",touch);
window.addEventListener("pagehide",lock);

$("restore").onclick=()=>run(async()=>{
 const generation=epoch;
 const file=$("backupFile").files[0];
 const p=$("pass").value;$("pass").value="";
 if(!file||file.size>40000||p.length<12){status("Select a valid backup and enter its passphrase.");return;}
 if(await store()){status("Restore is restricted to an empty vault to prevent overwriting existing data.");return;}
 const v=JSON.parse(await file.text());
 if(v.version!==1||typeof v.salt!=="string"||typeof v.iv!=="string"||typeof v.ciphertext!=="string")throw Error("format");
 const s=un(v.salt),iv=un(v.iv),ct=un(v.ciphertext);
 if(s.length!==16||iv.length!==12||ct.length<16||ct.length>24016)throw Error("size");
 const k=await derive(p,s);
 await crypto.subtle.decrypt({name:"AES-GCM",iv},k,ct);
 if(generation!==epoch)return;
 const d=await db;
 await new Promise((resolve,reject)=>{const t=d.transaction("vault","readwrite");t.objectStore("vault").add({version:1,salt:b64(s),iv:b64(iv),ciphertext:b64(ct)},"notes");t.oncomplete=resolve;t.onabort=()=>reject(t.error);});
 $("backupFile").value="";status("Backup restored. Unlock with its original passphrase.");
});

async function compareWrite(expected,next){
 const d=await db;
 return new Promise((resolve,reject)=>{
  const t=d.transaction("vault","readwrite"),s=t.objectStore("vault"),r=s.get("notes");
  r.onsuccess=()=>{if(r.result?.ciphertext!==expected){t.abort();return;}s.put(next,"notes");};
  t.oncomplete=resolve;t.onabort=()=>reject(Error("Vault changed in another tab"));t.onerror=()=>reject(t.error);
 });
}
