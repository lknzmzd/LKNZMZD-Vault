const {defineConfig}=require('@playwright/test');
module.exports=defineConfig({
 testDir:'./tests/browser',
 timeout:60000,
 workers:1,
 use:{baseURL:'http://127.0.0.1:4173',browserName:'chromium',headless:true},
 webServer:{command:'python3 -m http.server 4173 --bind 127.0.0.1 --directory public',url:'http://127.0.0.1:4173',reuseExistingServer:!process.env.CI,timeout:30000}
});
