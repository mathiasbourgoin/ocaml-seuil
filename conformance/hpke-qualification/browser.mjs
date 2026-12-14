import {CipherSuite, DhkemP256HkdfSha256, HkdfSha256, Aes128Gcm} from '/node_modules/@hpke/core/esm/mod.js';
const hex = s => Uint8Array.from(s.match(/../g) ?? [], x => parseInt(x,16));
const same = (a,b) => JSON.stringify([...new Uint8Array(a)]) === JSON.stringify([...new Uint8Array(b)]);
export async function run(v, rustMessage) {
 const suite = new CipherSuite({kem:new DhkemP256HkdfSha256(),kdf:new HkdfSha256(),aead:new Aes128Gcm()});
 const recipientKey=await suite.kem.deriveKeyPair(hex(v.ikmR));
 const senderKey=await suite.kem.deriveKeyPair(hex(v.ikmS));
 const ephem=await suite.kem.deriveKeyPair(hex(v.ikmE));
 const params={recipientKey, senderPublicKey:senderKey.publicKey, enc:hex(v.enc), info:hex(v.info)};
 const make=()=>suite.createRecipientContext(params);
 const receiver=await make();
 const sender=await suite.createSenderContext({recipientPublicKey:recipientKey.publicKey,senderKey,ekm:ephem,info:hex(v.info)});
 if(!same(sender.enc,hex(v.enc))) throw Error('enc KAT');
 for(const e of v.encryptions) {
  if(!same(await receiver.open(hex(e.ct),hex(e.aad)),hex(e.pt))) throw Error('receiver KAT');
  if(!same(await sender.seal(hex(e.pt),hex(e.aad)),hex(e.ct))) throw Error('sender KAT');
 }
 const e=v.encryptions[0];
 async function refuse(p,ct,aad) {const r=await suite.createRecipientContext(p);let failed=false;try{await r.open(ct,aad);}catch{failed=true;}if(!failed)throw Error('negative accepted');}
 const altered=hex(e.ct);altered[0]^=1;
 await refuse(params,altered,hex(e.aad));
 await refuse(params,hex(e.ct),new TextEncoder().encode('changed aad'));
 await refuse({...params,info:new TextEncoder().encode('changed info')},hex(e.ct),hex(e.aad));
 await refuse({...params,senderPublicKey:recipientKey.publicKey},hex(e.ct),hex(e.aad));
 const cross=await suite.createRecipientContext({...params,enc:hex(rustMessage.enc)});
 if(!same(await cross.open(hex(rustMessage.ct),hex(rustMessage.aad)),hex(rustMessage.pt))) throw Error('native to browser mismatch');
 const crossParams={...params,enc:hex(rustMessage.enc)};
 const alteredCross=hex(rustMessage.ct);alteredCross[0]^=1;
 await refuse(crossParams,alteredCross,hex(rustMessage.aad));
 await refuse(crossParams,hex(rustMessage.ct),new TextEncoder().encode('changed aad'));
 await refuse({...crossParams,info:new TextEncoder().encode('changed info')},hex(rustMessage.ct),hex(rustMessage.aad));
 await refuse({...crossParams,senderPublicKey:recipientKey.publicKey},hex(rustMessage.ct),hex(rustMessage.aad));
 const browserSender=await suite.createSenderContext({recipientPublicKey:recipientKey.publicKey,senderKey,info:hex(v.info)});
 const text=new TextEncoder().encode('Browser to Rust: terminal input\n');
 const pt=new Uint8Array([...text,0,255,128]);
 const aad=new TextEncoder().encode('qualification/direction=client-to-runner/epoch=2');
 const ct=await browserSender.seal(pt,aad);
 const ashex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
 return {mode:2,messages:v.encryptions.length,engine:navigator.userAgent,positive:'sender+receiver official KAT; native to browser',negatives:8,browserMessage:{enc:ashex(browserSender.enc),ct:ashex(ct),pt:ashex(pt),aad:ashex(aad)}};
}
