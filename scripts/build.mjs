import {readFileSync,writeFileSync,mkdirSync,rmSync,readdirSync} from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
const root=process.cwd(),assets={};
const mime={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.svg':'image/svg+xml','.webmanifest':'application/manifest+json','.txt':'text/plain; charset=utf-8'};
for(const file of ['index.html',...readdirSync('static').map(f=>'static/'+f)]){
  const binary=file.endsWith('.png');
  assets['/'+file]={body:readFileSync(file,binary?'base64':'utf8'),type:binary?'image/png':mime[path.extname(file)]||'text/plain',binary};
}
let api=readFileSync('worker/api.mjs','utf8').replace(/^export /gm,'');
const entry=readFileSync('worker/index.js','utf8').replace(/^import .*;\n/gm,'');
const version='v2-'+createHash('sha256').update(JSON.stringify(assets)+api+entry).digest('hex').slice(0,12);
for(const asset of Object.values(assets))if(typeof asset.body==='string')asset.body=asset.body.replaceAll('v2-1',version);
api=api.replaceAll('v2-1',version);
rmSync('dist',{recursive:true,force:true});mkdirSync('dist/server',{recursive:true});mkdirSync('dist/.openai',{recursive:true});
writeFileSync('dist/server/index.js','const ASSETS='+JSON.stringify(assets)+';\n'+api+'\n'+entry);
writeFileSync('dist/.openai/hosting.json',readFileSync('.openai/hosting.json'));
console.log('Built Parenting Together v2 with '+Object.keys(assets).length+' assets.');
