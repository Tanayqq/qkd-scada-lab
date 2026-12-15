import test from 'node:test';
import assert from 'node:assert/strict';
import {simulateScada} from './dist/scada.mjs';
import {aesEncryptRun,aesOpen,aesRandomKey} from './dist/crypto.mjs';

test('AES-GCM encrypts every sent SCADA message and decrypts every delivered one', async () => {
  const run=simulateScada({duration:6,pulseRate:50000},{pulses:10000,noise:.01,seed:42});
  const {records,summary}=await aesEncryptRun(run);
  const sent=run.messages.filter(m=>m.keyId),delivered=sent.filter(m=>m.status==='DELIVERED');
  assert.ok(delivered.length>0);
  assert.deepEqual([summary.encrypted,summary.decryptedVerified,summary.decryptFailures],[sent.length,delivered.length,0]);
  const record=records.get(delivered[0].id);
  assert.equal(record.sealed.length,record.plain.length+16);
  assert.ok(!Buffer.from(record.sealed).toString('latin1').includes(record.plain.slice(1,9)));
  assert.equal((await aesOpen(record)).text,record.plain);
  assert.equal((await aesOpen(record,{tamper:true})).ok,false);
  assert.equal((await aesOpen({...record,header:record.header+' '})).ok,false);
  assert.equal((await aesOpen(record,{key:(await aesRandomKey()).key})).ok,false);
  assert.equal(new Set(sent.map(m=>m.keyId+Buffer.from(records.get(m.id).nonce).toString('hex'))).size,sent.length);
});
