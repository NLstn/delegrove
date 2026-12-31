import test from "node:test";
import assert from "node:assert/strict";
import { exactOrigin, browserDestination } from "./destination.ts";

const origin="https://delegrove.example.com";
const id="a0000000-0000-4000-8000-000000000001";
test("strict HTTPS root and exact session link",()=>{
  assert.equal(exactOrigin("https://DELEGROVE.example.com:443/"),origin);
  assert.equal(exactOrigin("https://delegrove:8443"),"https://delegrove:8443");
  assert.equal(browserDestination(origin,""),origin+"/");
  assert.equal(browserDestination(origin,id.toUpperCase()),origin+"/#session="+id);
  assert.equal(browserDestination(origin,origin+"/#session="+id),origin+"/#session="+id);
});
test("no credentials, arbitrary targets, redirects or internal schemes",()=>{
  for(const s of ["http://delegrove.example.com","https://user@delegrove.example.com","https://delegrove.example.com.evil/path","https://delegrove.example.com/?q=x","https://delegrove.example.com/#fragment","https://delegrove.example.com\\@elsewhere.test","https://delegrove.example.com\n","https://a..example.com","https://host:0","https://host:65536","https://127.1","https://0x7f000001","https://example.123","https://host:00000","file:///tmp/test","javascript:alert(1)"])assert.equal(exactOrigin(s),undefined,s);
  for(const s of ["00000000-0000-0000-0000-000000000000",origin+"/#session="+id+"?extra",origin+"/#session="+id+"\n","https://elsewhere.test/#session="+id,"#session="+id,id+"%00","../"+id])assert.equal(browserDestination(origin,s),undefined,s);
});

import {conversationDestination, pairingBrowserDestination} from "./destination.ts";
test("pairing derives one fixed origin and opaque UUID, never a code or arbitrary URL",()=>{
  const origin="https://delegrove.example.test:8443";
  const sid="80000000-0000-4000-8000-000000000001";
  const challenge="80000000-0000-4000-8000-000000000002";
  assert.deepEqual(conversationDestination(origin,origin+"/#session="+sid),{
    origin,sessionId:sid,socket:"wss://delegrove.example.test:8443/desktop/conversation"
  });
  assert.equal(pairingBrowserDestination(origin,challenge),origin+"/#desktop-pair="+challenge);
  for(const bad of ["",sid+"?code=12345678","https://elsewhere.test/#session="+sid,sid+"\n"])
    assert.equal(conversationDestination(origin,bad),undefined);
  for(const bad of [challenge+"?code=12345678",challenge+"\n","00000000-0000-0000-0000-000000000000"])
    assert.equal(pairingBrowserDestination(origin,bad),undefined);
  assert.equal(pairingBrowserDestination("http://delegrove.example.test",challenge),undefined);
});
