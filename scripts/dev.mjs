// Local QA only. Hosted deployment uses the managed D1 and R2 bindings.
import {createServer} from 'node:http';
import {Readable} from 'node:stream';
import {localEnvironment} from './local-store.mjs';
import worker from '../dist/server/index.js';
const env=localEnvironment('.local');
createServer(async(incoming,outgoing)=>{
  try{
    const origin=incoming.headers.origin||'http://'+incoming.headers.host;
    const request=new Request(new URL(incoming.url,origin),{method:incoming.method,headers:incoming.headers,...(['GET','HEAD'].includes(incoming.method)?{}:{body:Readable.toWeb(incoming),duplex:'half'})});
    const response=await worker.fetch(request,env,{});
    outgoing.writeHead(response.status,Object.fromEntries(response.headers));
    if(response.body)Readable.fromWeb(response.body).pipe(outgoing);else outgoing.end();
  }catch{outgoing.writeHead(500);outgoing.end('Local preview could not complete the request.');}
}).listen(Number(process.env.PORT||3000),'0.0.0.0');
