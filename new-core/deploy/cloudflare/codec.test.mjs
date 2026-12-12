import assert from 'node:assert';
import { FrameParser, encodeFrame, parseAddr, FrameOpen, FrameData } from './codec.js';
// W1 round-trip incl. split delivery
const wire = Buffer.concat([encodeFrame({type:FrameOpen,stream:7,addr:'example.com:443'}),
  encodeFrame({type:FrameData,stream:7,priority:2,data:new Uint8Array([1,2,3])})]);
const p = new FrameParser(); let frames = [];
for (const b of wire) frames.push(...p.push(new Uint8Array([b])));
assert.equal(frames.length, 2);
assert.equal(frames[0].addr, 'example.com:443'); assert.equal(frames[0].stream, 7);
assert.deepEqual([...frames[1].data], [1,2,3]); assert.equal(frames[1].priority, 2);
// Go-compat vector: type1 pri0 stream1 addrLen3 "a:1" dataLen0
assert.deepEqual([...encodeFrame({type:1,stream:1,addr:'a:1'})], [1,0,1,3,97,58,49,0]);
assert.deepEqual(parseAddr('[2001:db8::1]:443'), {hostname:'2001:db8::1',port:443});
assert.throws(() => parseAddr('noport'));
console.log('codec tests PASS');
