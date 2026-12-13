import { ASSETS } from './assets.generated.mjs';
import { handleApi } from './api.mjs';

export default {
  async fetch(request,env,ctx){
    const url=new URL(request.url);
    let response;
    if(url.pathname.startsWith('/api/')||url.pathname==='/health')response=await handleApi(request,env);
    else {
      const path=url.pathname==='/'?'/index.html':url.pathname;
      const asset=ASSETS[path];
      if(!asset)response=new Response('Not found',{status:404});
      else if(!['GET','HEAD'].includes(request.method))response=new Response('Method not allowed',{status:405});
      else response=new Response(request.method==='HEAD'?null:asset.binary?Uint8Array.from(atob(asset.body),c=>c.charCodeAt(0)):asset.body,{headers:{'Content-Type':asset.type,'Cache-Control':path.endsWith('sw.js')||path.endsWith('.html')?'no-cache':'public, max-age=3600',...(path.endsWith('sw.js')?{'Service-Worker-Allowed':'/'}:{})}});
    }
    const headers=new Headers(response.headers);
    headers.set('X-Content-Type-Options','nosniff');
    headers.set('Referrer-Policy','same-origin');
    headers.set('Permissions-Policy','camera=(self), microphone=(), geolocation=()');
    headers.set('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'");
    return new Response(response.body,{status:response.status,headers});
  }
};
