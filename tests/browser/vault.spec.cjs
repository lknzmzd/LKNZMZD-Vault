const {test,expect}=require('@playwright/test');
const passphrase='correct horse battery staple 2027';
async function createVault(page){
 await page.goto('/');
 await page.locator('#pass').fill(passphrase);
 await page.locator('#unlock').click();
 await expect(page.locator('#vault')).toBeVisible({timeout:30000});
}
async function addRecord(page){
 await page.locator('#newRecord').click();
 await page.locator('#recordTitle').fill('Browser test record');
 await page.locator('#category').fill('Test');
 await page.locator('#notes').fill('Private browser test contents');
 await page.locator('#favorite').check();
 await page.locator('#save').click();
 await expect(page.locator('#status')).toContainText('Encrypted and saved',{timeout:30000});
}
test('create, save, lock, reload and unlock',async({page})=>{
 await createVault(page);
 await addRecord(page);
 await page.locator('#lock').click();
 await expect(page.locator('#gate')).toBeVisible();
 await page.reload();
 await page.locator('#pass').fill(passphrase);
 await page.locator('#unlock').click();
 await expect(page.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
 await expect(page.locator('#favorite')).toBeChecked();
});
test('encrypted backup can be restored in a fresh browser context',async({page,browser})=>{
 await createVault(page);
 await addRecord(page);
 const downloadPromise=page.waitForEvent('download');
 await page.locator('#backup').click();
 const download=await downloadPromise;
 const bytes=await require('node:fs/promises').readFile(await download.path());
 const envelope=JSON.parse(bytes.toString('utf8'));
 expect(envelope.ciphertext).toBeTruthy();
 expect(bytes.toString('utf8')).not.toContain('Private browser test contents');
 const fresh=await browser.newContext();
 try{
  const restored=await fresh.newPage();
  await restored.goto('/');
  await restored.locator('#gate details').first().evaluate(el=>el.open=true);
  await restored.locator('#pass').fill(passphrase);
  await restored.locator('#backupFile').setInputFiles({name:'vault-encrypted.json',mimeType:'application/json',buffer:bytes});
  await restored.locator('#restore').click();
  await expect(restored.locator('#status')).toContainText('Backup restored',{timeout:30000});
  await restored.locator('#pass').fill(passphrase);
  await restored.locator('#unlock').click();
  await expect(restored.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
 }finally{await fresh.close();}
});
test('master passphrase rotation preserves records',async({page})=>{
 await createVault(page);
 await addRecord(page);
 await page.locator('#rotatePass').locator('xpath=ancestor::details').evaluate(el=>el.open=true);
 await page.locator('#oldPass').fill(passphrase);
 await page.locator('#newPass').fill('replacement master passphrase 2027');
 await page.locator('#confirmPass').fill('replacement master passphrase 2027');
 page.once('dialog',dialog=>dialog.accept());
 await page.locator('#rotatePass').click();
 await expect(page.locator('#status')).toContainText('Passphrase changed',{timeout:30000});
 await page.locator('#lock').click();
 await page.locator('#pass').fill('replacement master passphrase 2027');
 await page.locator('#unlock').click();
 await expect(page.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
});

test('attachments survive encrypted save and browser reload',async({page})=>{
 await createVault(page);
 await page.locator('#newRecord').click();
 await page.locator('#recordTitle').fill('Attachment test');
 await page.locator('#attachmentFile').setInputFiles({name:'evidence.txt',mimeType:'text/plain',buffer:Buffer.from('attachment is private')});
 await expect(page.locator('#attachmentInfo')).toContainText('evidence.txt');
 await page.locator('#save').click();
 await expect(page.locator('#status')).toContainText('Encrypted and saved',{timeout:30000});
 await page.reload();
 await page.locator('#pass').fill(passphrase);
 await page.locator('#unlock').click();
 await expect(page.locator('#attachmentInfo')).toContainText('evidence.txt',{timeout:30000});
 const downloadPromise=page.waitForEvent('download');
 await page.locator('#attachmentInfo button').filter({hasText:'Download'}).click();
 const download=await downloadPromise;
 const bytes=await require('node:fs/promises').readFile(await download.path());
 expect(bytes.toString()).toBe('attachment is private');
});
test('second tab cannot silently overwrite a changed vault',async({page,context})=>{
 await createVault(page);
 await addRecord(page);
 const second=await context.newPage();
 await second.goto('/');
 await second.locator('#pass').fill(passphrase);
 await second.locator('#unlock').click();
 await expect(second.locator('#vault')).toBeVisible({timeout:30000});
 await second.locator('#notes').fill('Stale second tab update');
 await page.locator('#notes').fill('First tab update');
 await page.locator('#save').click();
 await expect(page.locator('#status')).toContainText('Encrypted and saved',{timeout:30000});
 await expect(second.locator('#status')).toContainText('Unsaved edits are still visible',{timeout:30000});
 await second.locator('#save').click();
 await expect(second.locator('#status')).toContainText('Vault changed in another tab',{timeout:30000});
 await page.reload();
 await page.locator('#pass').fill(passphrase);
 await page.locator('#unlock').click();
 await expect(page.locator('#notes')).toHaveValue('First tab update',{timeout:30000});
});
test('wrong passphrase cannot unlock existing encrypted vault',async({page})=>{
 await createVault(page);
 await addRecord(page);
 await page.locator('#lock').click();
 await page.locator('#pass').fill('incorrect passphrase 2027');
 await page.locator('#unlock').click();
 await expect(page.locator('#gate')).toBeVisible();
 await expect(page.locator('#status')).toContainText('Operation failed',{timeout:30000});
});

test('inactivity auto-lock clears visible private data',async({page})=>{
 await page.clock.install();
 await createVault(page);
 await addRecord(page);
 await page.locator('#timeout').selectOption('1');
 await page.locator('#notes').click();
 await page.clock.fastForward(61000);
 await expect(page.locator('#gate')).toBeVisible({timeout:10000});
 await expect(page.locator('#vault')).toBeHidden();
 await expect(page.locator('#notes')).toHaveValue('');
 await expect(page.locator('#pass')).toHaveValue('');
});
test('tampered encrypted backup is rejected without creating a vault',async({page,browser})=>{
 await createVault(page);
 await addRecord(page);
 const pending=page.waitForEvent('download');
 await page.locator('#backup').click();
 const download=await pending;
 const data=JSON.parse((await require('node:fs/promises').readFile(await download.path())).toString('utf8'));
 const ciphertext=Buffer.from(data.ciphertext,'base64');
 ciphertext[0]^=1;
 data.ciphertext=ciphertext.toString('base64');
 const fresh=await browser.newContext();
 try{
  const restored=await fresh.newPage();
  await restored.goto('/');
  await restored.locator('#gate details').first().evaluate(el=>el.open=true);
  await restored.locator('#pass').fill(passphrase);
  await restored.locator('#backupFile').setInputFiles({name:'tampered-backup.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
  await restored.locator('#restore').click();
  await expect(restored.locator('#status')).toContainText('Operation failed',{timeout:30000});
  await expect(restored.locator('#gate')).toBeVisible();
  await restored.locator('#pass').fill(passphrase);
  await restored.locator('#unlock').click();
  await expect(restored.locator('#vault')).toBeVisible({timeout:30000});
  await expect(restored.locator('#count')).toContainText('0 saved records');
 }finally{await fresh.close();}
});

test('locking during an in-flight save never reopens or repopulates the vault',async({page})=>{
 await createVault(page);
 await addRecord(page);
 await page.locator('#notes').fill('Pending encrypted change');
 await page.evaluate(()=>{
  const original=crypto.subtle.encrypt.bind(crypto.subtle);
  let release;
  window.__releaseEncryption=()=>release?.();
  crypto.subtle.encrypt=async(...args)=>{
   if(!release)await new Promise(resolve=>{release=resolve;});
   return original(...args);
  };
 });
 await page.locator('#save').click();
 await expect.poll(()=>page.evaluate(()=>typeof window.__releaseEncryption)).toBe('function');
 page.once('dialog',dialog=>dialog.accept());
 await page.locator('#lock').click();
 await expect(page.locator('#gate')).toBeVisible();
 await page.evaluate(()=>window.__releaseEncryption());
 await expect(page.locator('#vault')).toBeHidden();
 await expect(page.locator('#notes')).toHaveValue('');
 await expect(page.locator('#status')).toContainText('Locked.');
 await page.reload();
 await page.locator('#pass').fill(passphrase);
 await page.locator('#unlock').click();
 await expect(page.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
});

test('wrong backup passphrase does not poison subsequent valid restore',async({page,browser})=>{
 await createVault(page);
 await addRecord(page);
 const pending=page.waitForEvent('download');
 await page.locator('#backup').click();
 const download=await pending;
 const bytes=await require('node:fs/promises').readFile(await download.path());
 const fresh=await browser.newContext();
 try{
  const restored=await fresh.newPage();
  await restored.goto('/');
  await restored.locator('#gate details').first().evaluate(el=>el.open=true);
  const backup=restored.locator('#backupFile');
  await backup.setInputFiles({name:'encrypted-backup.json',mimeType:'application/json',buffer:bytes});
  await restored.locator('#pass').fill('incorrect recovery passphrase 2027');
  await restored.locator('#restore').click();
  await expect(restored.locator('#status')).toContainText('Operation failed',{timeout:30000});
  await expect(restored.locator('#gate')).toBeVisible();
  await backup.setInputFiles({name:'encrypted-backup.json',mimeType:'application/json',buffer:bytes});
  await restored.locator('#pass').fill(passphrase);
  await restored.locator('#restore').click();
  await expect(restored.locator('#status')).toContainText('Backup restored',{timeout:30000});
  await restored.locator('#pass').fill(passphrase);
  await restored.locator('#unlock').click();
  await expect(restored.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
 }finally{await fresh.close();}
});

test('restore cannot overwrite an existing encrypted vault',async({page})=>{
 await createVault(page);
 await addRecord(page);
 const pending=page.waitForEvent('download');
 await page.locator('#backup').click();
 const download=await pending;
 const bytes=await require('node:fs/promises').readFile(await download.path());
 await page.locator('#lock').click();
 await expect(page.locator('#gate')).toBeVisible();
 await page.locator('#gate details').first().evaluate(el=>el.open=true);
 await page.locator('#backupFile').setInputFiles({name:'existing-vault-backup.json',mimeType:'application/json',buffer:bytes});
 await page.locator('#pass').fill(passphrase);
 await page.locator('#restore').click();
 await expect(page.locator('#status')).toContainText('restricted to an empty vault',{timeout:30000});
 await page.locator('#pass').fill(passphrase);
 await page.locator('#unlock').click();
 await expect(page.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
});

test('concurrent restore attempts cannot overwrite one another',async({page,context,browser})=>{
 await createVault(page);
 await addRecord(page);
 const pending=page.waitForEvent('download');
 await page.locator('#backup').click();
 const download=await pending;
 const bytes=await require('node:fs/promises').readFile(await download.path());
 const fresh=await browser.newContext();
 try{
  const first=await fresh.newPage(),second=await fresh.newPage();
  await Promise.all([first.goto('/'),second.goto('/')]);
  for(const tab of [first,second]){
   await tab.locator('#gate details').first().evaluate(el=>el.open=true);
   await tab.locator('#backupFile').setInputFiles({name:'vault-encrypted.json',mimeType:'application/json',buffer:bytes});
   await tab.locator('#pass').fill(passphrase);
  }
  await Promise.all([first.locator('#restore').click(),second.locator('#restore').click()]);
  await expect.poll(async()=>[
   await first.locator('#status').textContent(),
   await second.locator('#status').textContent()
  ].filter(s=>s.includes('Backup restored')).length,{timeout:30000}).toBe(1);
  const statuses=await Promise.all([first.locator('#status').textContent(),second.locator('#status').textContent()]);
  expect(statuses.some(s=>s.includes('restricted to an empty vault')||s.includes('Operation failed'))).toBeTruthy();
  await first.locator('#pass').fill(passphrase);
  await first.locator('#unlock').click();
  await expect(first.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
 }finally{await fresh.close();}
});

test('stale tab cannot overwrite records after master passphrase rotation',async({page,context})=>{
 await createVault(page);
 await addRecord(page);
 const stale=await context.newPage();
 await stale.goto('/');
 await stale.locator('#pass').fill(passphrase);
 await stale.locator('#unlock').click();
 await expect(stale.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
 await page.locator('#rotatePass').locator('xpath=ancestor::details').evaluate(el=>el.open=true);
 await page.locator('#oldPass').fill(passphrase);
 await page.locator('#newPass').fill('replacement master passphrase 2027');
 await page.locator('#confirmPass').fill('replacement master passphrase 2027');
 page.once('dialog',dialog=>dialog.accept());
 await page.locator('#rotatePass').click();
 await expect(page.locator('#status')).toContainText('Passphrase changed',{timeout:30000});
 await expect(stale.locator('#gate')).toBeVisible({timeout:30000});
 await expect(stale.locator('#status')).toContainText('Locked automatically',{timeout:30000});
 await page.locator('#lock').click();
 await page.locator('#pass').fill('replacement master passphrase 2027');
 await page.locator('#unlock').click();
 await expect(page.locator('#notes')).toHaveValue('Private browser test contents',{timeout:30000});
});

test('external save locks a clean second tab automatically',async({page,context})=>{
 await createVault(page);
 await addRecord(page);
 const second=await context.newPage();
 await second.goto('/');
 await second.locator('#pass').fill(passphrase);
 await second.locator('#unlock').click();
 await expect(second.locator('#vault')).toBeVisible({timeout:30000});
 await page.locator('#notes').fill('First tab changed the encrypted record');
 await page.locator('#save').click();
 await expect(page.locator('#status')).toContainText('Encrypted and saved',{timeout:30000});
 await expect(second.locator('#gate')).toBeVisible({timeout:30000});
 await expect(second.locator('#notes')).toHaveValue('');
 await expect(second.locator('#status')).toContainText('Locked automatically',{timeout:30000});
});

test('returning to visible tab rechecks changed vault revision without broadcast',async({page,context})=>{
 await createVault(page);
 await addRecord(page);
 const second=await context.newPage();
 await second.goto('/');
 await second.locator('#pass').fill(passphrase);
 await second.locator('#unlock').click();
 await expect(second.locator('#vault')).toBeVisible({timeout:30000});
 await second.evaluate(()=>{if(vaultChannel)vaultChannel.onmessage=null;});
 await page.locator('#notes').fill('Updated while second tab was inactive');
 await page.locator('#save').click();
 await expect(page.locator('#status')).toContainText('Encrypted and saved',{timeout:30000});
 await second.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
 await expect(second.locator('#gate')).toBeVisible({timeout:30000});
 await expect(second.locator('#status')).toContainText('Locked automatically',{timeout:30000});
});
