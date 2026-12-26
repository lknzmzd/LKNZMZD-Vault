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
