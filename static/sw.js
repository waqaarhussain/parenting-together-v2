const VERSION=new URL(self.location.href).searchParams.get('v')||'v2-1';
const CACHE='parenting-together-v2-'+VERSION;
const PATHS=['/','/static/app.css','/static/app.js','/static/vault.js','/static/qrcode.js','/static/jsqr.js','/static/icon.svg','/static/manifest.webmanifest'];
self.addEventListener('install',event=>{
  event.waitUntil((async()=>{
    const cache=await caches.open(CACHE);
    for(const path of PATHS){
      const response=await fetch(path,{cache:'reload'});
      if(!response.ok||response.redirected)throw new Error('App shell could not be cached.');
      await cache.put(path,response);
    }
    await self.skipWaiting();
  })());
});
self.addEventListener('activate',event=>event.waitUntil((async()=>{
  await Promise.all((await caches.keys()).filter(k=>k.startsWith('parenting-together-v2-')&&k!==CACHE).map(k=>caches.delete(k)));
  await self.clients.claim();
})()));
self.addEventListener('fetch',event=>{
  const url=new URL(event.request.url);
  if(event.request.method!=='GET'||url.origin!==self.location.origin||!PATHS.includes(url.pathname))return;
  event.respondWith((async()=>{
    try{return await fetch(event.request);}
    catch{return (await caches.match(url.pathname))||new Response('Reconnect to open Parenting Together.',{status:503,headers:{'Content-Type':'text/plain'}});}
  })());
});
