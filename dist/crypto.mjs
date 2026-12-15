// AES-128-GCM through the browser's / Node's built-in Web Crypto API.
// The QKD model estimates key length but extracts no key bits, so each key ID gets a random 128-bit stand-in key.
const aesEncoder=new TextEncoder(),aesDecoder=new TextDecoder();
export const aesHex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
// 96-bit nonce: direction byte + per-key message counter, so a key never reuses a nonce.
export function aesNonce(direction,counter){const nonce=new Uint8Array(12);nonce[0]=direction==='downlink'?1:0;new DataView(nonce.buffer).setUint32(8,counter);return nonce;}
// Header travels in clear but is authenticated by the tag.
export const aesHeader=message=>`msg ${message.id} | ${message.direction} | ${message.keyId} | nonce ${message.nonceCounter}`;

export async function aesOpen(record,{key=record.key,tamper=false}={}) {
  const sealed=record.sealed.slice();if(tamper)sealed[0]^=1;
  try{return {ok:true,text:aesDecoder.decode(await globalThis.crypto.subtle.decrypt({name:'AES-GCM',iv:record.nonce,additionalData:aesEncoder.encode(record.header)},key,sealed))};}
  catch{return {ok:false,text:null};}
}

export async function aesRandomKey(){const raw=globalThis.crypto.getRandomValues(new Uint8Array(16));return {raw,key:await globalThis.crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt'])};}

// Encrypts every sent message with its key ID's key and decrypts every delivered one.
export async function aesEncryptRun(run) {
  if(!globalThis.crypto?.subtle)return null;
  const keys=new Map(),records=new Map(),sent=run.messages.filter(message=>message.keyId);
  for(const message of sent)if(!keys.has(message.keyId))keys.set(message.keyId,await aesRandomKey());
  await Promise.all(sent.map(async message=>{
    const {raw,key}=keys.get(message.keyId),nonce=aesNonce(message.direction,message.nonceCounter),header=aesHeader(message),plain=JSON.stringify(message.payload);
    const sealed=new Uint8Array(await globalThis.crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:aesEncoder.encode(header)},key,aesEncoder.encode(plain)));
    records.set(message.id,{message,key,keyHex:aesHex(raw),nonce,header,plain,sealed});
  }));
  const delivered=sent.filter(message=>message.status==='DELIVERED');
  const opened=await Promise.all(delivered.map(message=>aesOpen(records.get(message.id))));
  const verified=opened.filter((result,i)=>result.ok&&result.text===records.get(delivered[i].id).plain).length;
  return {records,summary:{cipher:'AES-128-GCM (Web Crypto)',keySource:'random 128-bit stand-in per QKD key ID',encrypted:sent.length,decryptedVerified:verified,decryptFailures:delivered.length-verified}};
}
