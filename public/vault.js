"use strict";
const $=id=>document.getElementById(id);
let pendingAttachment=null;
let key=null,salt=null,timer=null,busy=false,epoch=0,revision=null,records=[],selected=null;
const enc=new TextEncoder(),dec=new TextDecoder();
const MAX_BYTES=8*1024*1024;
const vaultChannel=typeof BroadcastChannel==="function"?new BroadcastChannel("lknzmzd-vault-revision"):null;
function announceRevision(){try{vaultChannel?.postMessage({type:"vault-revision"});}catch(_){/* Optional cross-tab signal. */}}
async function checkExternalRevision(){if(!key)return;const generation=epoch,expected=revision;try{const current=await store();if(!key||epoch!==generation)return;if(current?.ciphertext===expected)return;if(dirty()){status("Vault changed in another tab. Unsaved edits are still visible but cannot be saved. Copy them outside Vault, then lock and reopen.");return;}lock();status("Locked automatically: encrypted vault changed in another tab.");}catch(_){/* Keep vault usable if storage temporarily fails. */}}
if(vaultChannel)vaultChannel.onmessage=e=>{if(e.data?.type==="vault-revision")void checkExternalRevision();};
window.addEventListener("focus",()=>{void checkExternalRevision();});
document.addEventListener("visibilitychange",()=>{if(!document.hidden)void checkExternalRevision();});
const b64=b=>{const bytes=new Uint8Array(b);let s="";for(let i=0;i<bytes.length;i+=8192)s+=String.fromCharCode(...bytes.subarray(i,i+8192));return btoa(s);};
const un=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const random=n=>crypto.getRandomValues(new Uint8Array(n));
const status=s=>$("status").textContent=s;
const db=new Promise((resolve,reject)=>{const r=indexedDB.open("lknzmzd-vault",1);r.onupgradeneeded=()=>r.result.createObjectStore("vault");r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);});
async function store(value){const d=await db;return new Promise((resolve,reject)=>{const t=d.transaction("vault",value===undefined?"readonly":"readwrite");const s=t.objectStore("vault");const r=value===undefined?s.get("notes"):s.put(value,"notes");t.oncomplete=()=>resolve(r.result);t.onerror=()=>reject(t.error);t.onabort=()=>reject(t.error);});}
async function derive(p,s){const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveKey"]);return crypto.subtle.deriveKey({name:"PBKDF2",salt:s,iterations:600000,hash:"SHA-256"},k,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);}
async function seal(k,s,n){const iv=random(12);const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},k,enc.encode(n));return {version:1,salt:b64(s),iv:b64(iv),ciphertext:b64(ct)};}
function lock(){clipboardRevision++;clearTimeout(clipboardTimer);$("securityReport").textContent="";$("oldPass").value="";$("newPass").value="";$("confirmPass").value="";clearIdentity();clearCredentials();$("favorite").checked=false;$("expires").value="";$("libraryStats").textContent="";$("storageMeter").value=0;$("viewMode").value="all";pendingAttachment=null;$("attachmentFile").value="";$("attachmentInfo").textContent="";records=[];selected=null;if($("count"))$("count").textContent="";$("filter").replaceChildren(new Option("All categories",""));$("recordList")?.replaceChildren();for(const id of ["recordTitle","category","search"])if($(id))$(id).value="";epoch++;revision=null;clearTimeout(timer);key=null;salt=null;$("notes").value="";$("pass").value="";$("vault").hidden=true;$("gate").hidden=false;status("Locked. Unsaved changes discarded.");}
function touch(){clearTimeout(timer);if(key)timer=setTimeout(lock,Number($("timeout").value)*60000);}
async function run(fn){if(busy)return;busy=true;const generation=epoch;try{await fn();}catch(e){if(epoch!==generation)return;status(e.message==="Vault changed in another tab"?"Vault changed in another tab. Export unsaved text manually if needed, then lock and reopen.":"Operation failed. Check passphrase or browser storage.");}finally{busy=false;}}
$("unlock").onclick=()=>run(async()=>{const generation=epoch;const p=$("pass").value;$("pass").value="";if(p.length<12){status("Use at least 12 characters.");return;}let v=await store();const s=v?un(v.salt):random(16);const k=await derive(p,s);let n="";if(v){if(![1,2].includes(v.version))throw Error("version");n=dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:un(v.iv)},k,un(v.ciphertext)));}else {const initial=await seal(k,s,"");if(generation!==epoch)return;await compareWrite(undefined,initial,generation);announceRevision();v=initial;}if(generation!==epoch)return;const decoded=v.version===2?parseRecords(n):(n?[{id:crypto.randomUUID(),title:"Imported notes",category:"General",body:n}]:[]);key=k;salt=s;revision=v.ciphertext;records=decoded;selected=null;renderRecords();editRecord(records[0]?.id);$("gate").hidden=true;$("vault").hidden=false;status("Unlocked");touch();});
$("save").onclick=()=>run(async()=>{if(!key)return;const draft={id:selected||crypto.randomUUID(),title:$("recordTitle").value.trim()||"Untitled",category:$("category").value.trim()||"General",body:$("notes").value,identity:{type:$("identityType").value,holder:$("holder").value,number:$("documentNumber").value,issuer:$("issuer").value,issued:$("issued").value},credentials:{username:$("username").value,website:$("website").value,password:$("secret").value},attachments:pendingAttachment||[],favorite:$("favorite").checked,expires:$("expires").value,updatedAt:new Date().toISOString()};const updated=records.filter(r=>r.id!==draft.id).concat(draft);const n=JSON.stringify(updated);if(enc.encode(n).length>MAX_BYTES){status("Workspace exceeds the 8 MiB encrypted payload limit.");return;}const expected=revision,generation=epoch;const next=await seal(key,salt,n);next.version=2;if(!key||epoch!==generation)return;await compareWrite(expected,next,generation);announceRevision();if(!key||epoch!==generation)return;revision=next.ciphertext;records=updated;selected=draft.id;renderRecords();editRecord(draft.id);status("Encrypted and saved");touch();});
$("lock").onclick=()=>{if(!dirty()||confirm("Lock and discard unsaved changes?"))lock();}
$("backup").onclick=()=>run(async()=>{if(!key)return;const generation=epoch;const v=await store();if(!key||epoch!==generation||!v)return;if(v.ciphertext!==revision){status("Vault changed in another tab. Lock and reopen before exporting.");return;}const decrypted=dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:un(v.iv)},key,un(v.ciphertext)));if(!key||epoch!==generation)return;if(v.version===2){const parsed=parseRecords(decrypted);if(JSON.stringify(parsed)!==JSON.stringify(records)){status("Backup verification failed. Lock and reopen before exporting.");return;}}else if(records.length&&records[0]?.body!==decrypted){status("Backup verification failed. Lock and reopen before exporting.");return;}if(!key||epoch!==generation)return;const url=URL.createObjectURL(new Blob([JSON.stringify(v)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="vault-encrypted.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);lastBackup=revision;renderSecurity();status("Exported last saved encrypted notes. Keep the backup and its passphrase separately.");});
$("notes").addEventListener("input",touch);
window.addEventListener("pagehide",lock);

$("restore").onclick=()=>run(async()=>{
 const generation=epoch;
 const file=$("backupFile").files[0];
 const p=$("pass").value;$("pass").value="";
 if(!file||file.size>12000000||p.length<12){status("Select a valid backup and enter its passphrase.");return;}
 if(await store()){status("Restore is restricted to an empty vault to prevent overwriting existing data.");return;}
 const v=JSON.parse(await file.text());
 if(![1,2].includes(v.version)||typeof v.salt!=="string"||typeof v.iv!=="string"||typeof v.ciphertext!=="string")throw Error("format");
 const s=un(v.salt),iv=un(v.iv),ct=un(v.ciphertext);
 if(s.length!==16||iv.length!==12||ct.length<16||ct.length>MAX_BYTES+16)throw Error("size");
 const k=await derive(p,s);
 const restored=dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv},k,ct));if(enc.encode(restored).length>MAX_BYTES)throw Error("size");if(v.version===2)parseRecords(restored);
 if(generation!==epoch)return;
 const d=await db;
 await new Promise((resolve,reject)=>{const t=d.transaction("vault","readwrite");t.objectStore("vault").add({version:v.version,salt:b64(s),iv:b64(iv),ciphertext:b64(ct)},"notes");t.oncomplete=resolve;t.onabort=()=>reject(t.error);});
 $("backupFile").value="";status("Backup restored. Unlock with its original passphrase.");
});

async function compareWrite(expected,next,generation=epoch){
 const d=await db;
 return new Promise((resolve,reject)=>{
  const t=d.transaction("vault","readwrite"),s=t.objectStore("vault"),r=s.get("notes");
  r.onsuccess=()=>{if(epoch!==generation||r.result?.ciphertext!==expected){t.abort();return;}s.put(next,"notes");};
  t.oncomplete=resolve;t.onabort=()=>reject(Error("Vault changed in another tab"));t.onerror=()=>reject(t.error);
 });
}

function parseRecords(n){if(enc.encode(n).length>MAX_BYTES)throw Error("Workspace too large");const r=JSON.parse(n);if(!Array.isArray(r)||r.some(x=>!x||!["id","title","category","body"].every(k=>typeof x[k]==="string"))||r.some(x=>(x.identity!==undefined&&(!x.identity||!["type","holder","number","issuer","issued"].every(k=>typeof x.identity[k]==="string")))||(x.credentials!==undefined&&(!x.credentials||!["username","website","password"].every(k=>typeof x.credentials[k]==="string")))||(x.favorite!==undefined&&typeof x.favorite!=="boolean")||(x.expires!==undefined&&(typeof x.expires!=="string"||!/^\d{4}-\d{2}-\d{2}$|^$/.test(x.expires)))||(x.updatedAt!==undefined&&typeof x.updatedAt!=="string")||(x.attachment!=null&&!validAttachment(x.attachment))||(x.attachments!=null&&(!Array.isArray(x.attachments)||x.attachments.length>20||x.attachments.some(a=>!validAttachment(a)))))||new Set(r.map(x=>x.id)).size!==r.length)throw Error("Invalid records");return r;}
function renderRecords(){renderSecurity();const filter=$("filter"),old=filter.value;filter.replaceChildren(new Option("All categories",""));for(const c of [...new Set(records.map(r=>r.category))].sort())filter.add(new Option(c,c));filter.value=[...filter.options].some(o=>o.value===old)?old:"";const list=$("recordList");list.replaceChildren();const q=$("search").value.toLowerCase();const today=new Date().toLocaleDateString("sv-SE");const upcoming=new Date(Date.now()+30*86400000).toLocaleDateString("sv-SE");const mode=$("viewMode").value;const sort=$("sortMode").value;const ordered=[...records].sort((a,b)=>sort==="recent"?(b.updatedAt||"").localeCompare(a.updatedAt||""):sort==="expiry"?(a.expires||"9999").localeCompare(b.expires||"9999"):a.title.localeCompare(b.title));for(const r of ordered){if(mode==="identity"&&!r.identity?.type)continue;if(mode==="upcoming"&&!(r.expires&&r.expires>=today&&r.expires<=upcoming))continue;if(mode==="credentials"&&!r.credentials?.password)continue;if(mode==="favorites"&&!r.favorite)continue;if(mode==="documents"&&!(r.attachments?.length||r.attachment))continue;if(mode==="expired"&&!(r.expires&&r.expires<today))continue;if($("filter").value&&r.category!==$("filter").value)continue;if(![r.title,r.category,r.body].some(x=>x.toLowerCase().includes(q)))continue;const b=document.createElement("button");b.textContent=(r.favorite?"★ ":"")+r.title+" · "+r.category+((r.attachments?.length||Number(!!r.attachment))?" · "+(r.attachments?.length||1)+" files":"")+(r.expires?" · Expires "+r.expires:"");b.onclick=()=>{if(!busy&&key&&(!dirty()||confirm("Switch record? Unsaved edits will be discarded.")))editRecord(r.id);};list.append(b);} $("libraryStats").textContent=records.filter(r=>r.favorite).length+" favorites · "+records.reduce((n,r)=>n+(r.attachments?.length||Number(!!r.attachment)),0)+" files · "+records.filter(r=>r.expires&&r.expires<today).length+" expired · "+records.filter(r=>r.expires&&r.expires>=today&&r.expires<=upcoming).length+" due in 30 days";$("storageMeter").value=enc.encode(JSON.stringify(records)).length;$("count").textContent=records.length+" saved records · "+(enc.encode(JSON.stringify(records)).length/1024).toFixed(1)+" / 8192 KiB";}
function editRecord(id){const r=records.find(x=>x.id===id);selected=r?.id||null;clearIdentity();for(const [id,k] of identityFields)$(id).value=r?.identity?.[k]||"";clearCredentials();$("username").value=r?.credentials?.username||"";$("website").value=r?.credentials?.website||"";$("secret").value=r?.credentials?.password||"";credentialHealth();$("favorite").checked=!!r?.favorite;$("expires").value=r?.expires||"";pendingAttachment=r?.attachments||(r?.attachment?[r.attachment]:null);$("attachmentFile").value="";showAttachment();$("recordTitle").value=r?.title||"";$("category").value=r?.category||"";$("notes").value=r?.body||"";touch();}
$("search").oninput=()=>{if(key){renderRecords();touch();}};
$("newRecord").onclick=()=>{if(key&&!busy&&(!dirty()||confirm("Start new record? Unsaved edits will be discarded.")))editRecord(null);};
$("deleteRecord").onclick=()=>run(async()=>{if(!key||!selected||!confirm("Permanently delete this saved record?"))return;const updated=records.filter(r=>r.id!==selected);const generation=epoch,expected=revision;const next=await seal(key,salt,JSON.stringify(updated));next.version=2;if(!key||epoch!==generation)return;await compareWrite(expected,next,generation);announceRevision();if(!key||epoch!==generation)return;revision=next.ciphertext;records=updated;editRecord(null);renderRecords();status("Record deleted.");});

function dirty(){if(!key)return false;const r=records.find(x=>x.id===selected);return identityFields.some(([id,k])=>$(id).value!==(r?.identity?.[k]||""))||["username","website","secret"].some((id,i)=>$(id).value!==(r?.credentials?.[["username","website","password"][i]]||""))||$("favorite").checked!==!!r?.favorite||$("expires").value!==(r?.expires||"")||JSON.stringify(pendingAttachment||[])!==JSON.stringify(r?.attachments||(r?.attachment?[r.attachment]:[]))||$("recordTitle").value!==(r?.title||"")||$("category").value!==(r?.category||"")||$("notes").value!==(r?.body||"");}
for(const id of ["recordTitle","category"])$(id).addEventListener("input",touch);
$("timeout").onchange=touch;
$("filter").onchange=()=>{renderRecords();touch();};
window.addEventListener("beforeunload",e=>{if(dirty()){e.preventDefault();e.returnValue="";}});

function validAttachment(a){return a&&typeof a.name==="string"&&a.name.length<=255&&typeof a.data==="string"&&a.data.length<=4194304&&/^[A-Za-z0-9+/]*={0,2}$/.test(a.data)&&a.data.length%4===0;}

function showAttachment(){const list=$("attachmentInfo");if(!list)return;list.replaceChildren();const files=pendingAttachment||[];if(!files.length){list.textContent="No attachments";return;}files.forEach((f,i)=>{const row=document.createElement("div");const label=document.createElement("span");label.textContent=f.name+" · "+Math.ceil((f.data.length*3/4-(f.data.endsWith("==")?2:f.data.endsWith("=")?1:0))/1024)+" KiB";const download=document.createElement("button");download.textContent="Download";download.onclick=()=>downloadFile(i);const remove=document.createElement("button");remove.textContent="Remove";remove.onclick=()=>{if(key&&!busy&&confirm("Remove this attachment from draft?")){pendingAttachment=files.filter((_,j)=>j!==i);showAttachment();touch();}};row.append(label,download,remove);list.append(row);});}
$("attachmentFile").onchange=()=>run(async()=>{if(!key)return;const generation=epoch;const files=Array.from($("attachmentFile").files);$("attachmentFile").value="";const next=[...(pendingAttachment||[])];if(next.length+files.length>20||files.some(f=>f.size>3*1024*1024)){status("Maximum 20 attachments per record and 3 MiB per file.");return;}const total=next.reduce((n,f)=>n+f.data.length,0)+files.reduce((n,f)=>n+4*Math.ceil(f.size/3),0);if(total>MAX_BYTES){status("Attachments exceed workspace capacity.");return;}for(const f of files){const data=b64(await f.arrayBuffer());if(!key||epoch!==generation)return;next.push({name:f.name.slice(0,255),data});}pendingAttachment=next;showAttachment();touch();status("Attachments staged. Encrypt and save to keep them.");});
function downloadFile(i){if(!key||busy)return;const f=pendingAttachment?.[i];if(!f)return;const url=URL.createObjectURL(new Blob([un(f.data)],{type:"application/octet-stream"}));const a=document.createElement("a");a.href=url;a.download=f.name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);touch();status("Decrypted file downloaded. Protect the downloaded copy.");}

for(const id of ["viewMode","sortMode"])$(id).onchange=()=>{if(key){renderRecords();touch();}};
for(const id of ["favorite","expires"])$(id).onchange=touch;

function clearCredentials(){for(const id of ["username","website","secret"])$(id).value="";$("secret").type="password";$("credentialHealth").textContent="";}
function credentialHealth(){const p=$("secret").value;const reused=records.some(r=>r.id!==selected&&r.credentials?.password===p);$("credentialHealth").textContent=p?(p.length<12?"Short password":p.length<20?"Moderate length":"Long password")+(reused?" · Reused in another record":"")+" · Length check only, not a breach check":"No password";}
function generatePassword(n=24){const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*_-+=";let p="";const limit=256-256%alphabet.length;while(p.length<n){for(const x of random(32)){if(x<limit)p+=alphabet[x%alphabet.length];if(p.length===n)break;}}return p;}
$("generateSecret").onclick=()=>{if(!key||busy)return;if($("secret").value&&!confirm("Replace the draft password?"))return;$("secret").value=generatePassword(Number($("secretLength").value));credentialHealth();touch();};
$("showSecret").onclick=()=>{if(key){$("secret").type=$("secret").type==="password"?"text":"password";touch();}};
let clipboardTimer=null,clipboardRevision=0;
function canClearClipboard(current,copied){return current===copied;}
async function clearCopiedSecret(value,revisionAtCopy){
 if(revisionAtCopy!==clipboardRevision||!navigator.clipboard?.readText)return;
 try{const current=await navigator.clipboard.readText();if(revisionAtCopy===clipboardRevision&&canClearClipboard(current,value))await navigator.clipboard.writeText("");}catch(_){/* Clipboard access may be denied when the tab is inactive. */}
}
$("copySecret").onclick=()=>run(async()=>{
 if(!key||!$("secret").value)return;
 const value=$("secret").value,generation=epoch;
 if(!navigator.clipboard?.writeText){status("Clipboard API unavailable in this browser.");return;}
 await navigator.clipboard.writeText(value);
 if(!key||generation!==epoch)return;
 clipboardRevision++;
 const copyId=clipboardRevision;
 clearTimeout(clipboardTimer);
 clipboardTimer=setTimeout(()=>{clearCopiedSecret(value,copyId);},30000);
 status("Password copied. Vault will attempt to clear it after 30 seconds; your browser may block this.");
 touch();
});
for(const id of ["username","website","secret"])$(id).addEventListener("input",()=>{credentialHealth();touch();});

const identityFields=[["identityType","type"],["holder","holder"],["documentNumber","number"],["issuer","issuer"],["issued","issued"]];
function clearIdentity(){for(const [id] of identityFields)$(id).value="";$("documentNumber").type="password";}
$("showNumber").onclick=()=>{if(key){$("documentNumber").type=$("documentNumber").type==="password"?"text":"password";touch();}};
$("applyTemplate").onclick=()=>{if(!key||busy)return;const type=$("identityType").value;if(!type)return;if(!$("recordTitle").value)$("recordTitle").value=type;if(!$("category").value)$("category").value=type==="Recovery codes"?"Recovery":"Identity";if(!$("notes").value)$("notes").value=type==="Recovery codes"?"Service:\nRecovery codes:\n":type==="Software license"?"Product:\nLicense key:\n":"Additional information:\n";touch();};
for(const [id] of identityFields)$(id).addEventListener("input",touch);

let lastBackup=null;
function renderSecurity(){const passwords=records.map(r=>r.credentials?.password).filter(Boolean);const counts=new Map();for(const p of passwords)counts.set(p,(counts.get(p)||0)+1);const short=passwords.filter(p=>p.length<12).length,reused=passwords.filter(p=>counts.get(p)>1).length;const report=$("securityReport");report.replaceChildren();for(const t of [passwords.length+" saved credentials",short+" passwords shorter than 12 characters",reused+" credentials sharing passwords",lastBackup===revision&&revision?"Backup export requested for current revision this session":"Current revision backup not confirmed this session","Auto-lock enabled · "+$("timeout").value+" minutes"]){const p=document.createElement("p");p.textContent=t;report.append(p);}}
$("rotatePass").onclick=()=>run(async()=>{if(!key)return;if(dirty()){status("Save or discard your draft before changing the passphrase.");return;}const old=$("oldPass").value,p=$("newPass").value,c=$("confirmPass").value;for(const id of ["oldPass","newPass","confirmPass"])$(id).value="";if(p.length<16||p!==c||p===old){status("Use a different passphrase of at least 16 characters and confirm it.");return;}if(!confirm("Change master passphrase? Existing exported backups will still require their original passphrase."))return;const generation=epoch,expected=revision,v=await store();if(!v||v.ciphertext!==expected)throw Error("Vault changed in another tab");const previous=await derive(old,un(v.salt));await crypto.subtle.decrypt({name:"AES-GCM",iv:un(v.iv)},previous,un(v.ciphertext));const nextSalt=random(16),nextKey=await derive(p,nextSalt);const payload=JSON.stringify(records);if(enc.encode(payload).length>MAX_BYTES)throw Error("size");const next=await seal(nextKey,nextSalt,payload);next.version=2;if(!key||epoch!==generation)return;await compareWrite(expected,next,generation);announceRevision();if(!key||epoch!==generation)return;key=nextKey;salt=nextSalt;revision=next.ciphertext;lastBackup=null;renderSecurity();touch();status("Passphrase changed. Export a new encrypted backup now.");});
$("timeout").addEventListener("change",()=>{if(key)renderSecurity();});
