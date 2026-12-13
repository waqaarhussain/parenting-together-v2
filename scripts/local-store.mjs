import {DatabaseSync} from 'node:sqlite';
import {readFileSync,mkdirSync,existsSync,writeFileSync,unlinkSync} from 'node:fs';
import path from 'node:path';

export class LocalD1 {
  constructor(filename){
    this.db=new DatabaseSync(filename);this.db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;');
    if(!this.db.prepare("SELECT 1 FROM sqlite_master WHERE name='users'").get())this.db.exec(readFileSync(new URL('../drizzle/0000_initial.sql',import.meta.url),'utf8'));
  }
  prepare(sql){let args=[];const db=this.db;const execute=()=>{const results=db.prepare(sql).all(...args);return {success:true,results,meta:{changes:db.prepare('SELECT changes() n').get().n}};};return {bind(...values){args=values;return this;},async first(){return execute().results[0]||null;},async all(){return execute();},async run(){return execute();},execute};}
  async batch(statements){this.db.exec('BEGIN');try{const result=statements.map(s=>s.execute());this.db.exec('COMMIT');return result;}catch(error){this.db.exec('ROLLBACK');throw error;}}
}
export function localEnvironment(directory){
  mkdirSync(directory,{recursive:true});
  const destination=key=>{if(!/^receipts\/\d+\/[a-f0-9-]+\.ptenc$/.test(key))throw new Error('Invalid object key');return path.join(directory,key);};
  return {DB:new LocalD1(path.join(directory,'dev.sqlite')),BUCKET:{
    async put(key,value){const file=destination(key);mkdirSync(path.dirname(file),{recursive:true});writeFileSync(file,new Uint8Array(value));},
    async get(key){const file=destination(key);return existsSync(file)?{body:new Blob([readFileSync(file)]).stream()}:null;},
    async delete(key){const file=destination(key);if(existsSync(file))unlinkSync(file);}
  }};
}
