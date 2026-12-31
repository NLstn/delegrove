import test from "node:test";
import assert from "node:assert/strict";
import {sessionLink, rememberSessionLink, takeSessionLink} from "../src/session-link.ts";
const id="a0000000-0000-4000-8000-000000000001";
const hash="#session="+id;
function storage(){const map=new Map();return {getItem:k=>map.get(k)??null,setItem:(k,v)=>map.set(k,v),removeItem:k=>map.delete(k)}}
test("exact opaque UUID fragment only",()=>{
  assert.equal(sessionLink(hash),id);
  assert.equal(sessionLink(hash.toUpperCase().replace("#SESSION=", "#session=")),id);
  assert.equal(sessionLink(""),undefined);
  for(const malformed of ["#session=00000000-0000-0000-0000-000000000000",hash+"/",hash+"&team=other",hash+"%00","#session=https://elsewhere.test","#session="])assert.equal(sessionLink(malformed),null);
});
test("same-tab link intent expires and is consumed once",()=>{
  const s=storage();
  rememberSessionLink(s,hash,1000);
  assert.equal(takeSessionLink(s,1001),hash);
  assert.equal(takeSessionLink(s,1002),undefined);
  rememberSessionLink(s,hash,1000);
  assert.equal(takeSessionLink(s,601001),undefined);
  rememberSessionLink(s,hash,1000);
  rememberSessionLink(s,"",1001);
  assert.equal(takeSessionLink(s,1002),undefined);
  rememberSessionLink(s,"#session=invalid",1000);
  assert.equal(takeSessionLink(s,1001),undefined);
});
