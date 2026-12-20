const fs=require('node:fs');
const path=require('node:path');
const s=require('selfsigned');
(async()=>{const d=path.resolve(__dirname,'../../.data');fs.mkdirSync(d,{recursive:true});const p=await s.generate([{name:'commonName',value:'localhost'}],{keySize:2048,notAfterDate:new Date(Date.now()+365*86400000),extensions:[{name:'subjectAltName',altNames:[{type:2,value:'localhost'},{type:7,ip:'127.0.0.1'}]}]});fs.writeFileSync(path.join(d,'private.key'),p.private,{mode:384,flag:'wx'});fs.writeFileSync(path.join(d,'cert.pem'),p.cert,{flag:'wx'});})().catch(e=>{console.error(e.message);process.exit(1)});
