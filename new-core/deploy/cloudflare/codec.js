// W1 frame codec, mirror of wallcore/frame.go (original WallCore wire format).
export const FrameOpen=1,FrameData=2,FrameClose=3,FrameUDP=4,FramePing=5,FramePong=6,FramePad=7;
export function encodeFrame(f){
  const addr=new TextEncoder().encode(f.addr||''), data=f.data||new Uint8Array(0);
  const parts=[new Uint8Array([f.type,(f.priority||0)&3]),uvarint(f.stream||0),uvarint(addr.length),addr,uvarint(data.length),data];
  const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0)); let o=0;
  for(const p of parts){out.set(p,o);o+=p.length;} return out;
}
function uvarint(n){const b=[];let x=BigInt(n);while(x>=128n){b.push(Number(x&127n)|128);x>>=7n;}b.push(Number(x));return new Uint8Array(b);}
function readUvarint(buf,pos){let x=0n,s=0n;for(let i=pos;i<buf.length&&i<pos+10;i++){const b=buf[i];x|=BigInt(b&127)<<s;if(!(b&128))return{value:Number(x),next:i+1};s+=7n;}return null;}
// Incremental parser: push bytes, get complete frames.
export class FrameParser{
  constructor(){this.buf=new Uint8Array(0);}
  push(chunk){const b=new Uint8Array(this.buf.length+chunk.length);b.set(this.buf);b.set(chunk,this.buf.length);this.buf=b;const out=[];let f;while((f=this.next()))out.push(f);return out;}
  next(){const buf=this.buf;if(buf.length<2)return null;let p=2;
    const stream=readUvarint(buf,p);if(!stream)return null;p=stream.next;
    const al=readUvarint(buf,p);if(!al)return null;p=al.next;
    if(al.value>512)throw new Error('addr too large');
    if(buf.length<p+al.value)return null;
    const addr=new TextDecoder().decode(buf.slice(p,p+al.value));p+=al.value;
    const dl=readUvarint(buf,p);if(!dl)return null;p=dl.next;
    if(dl.value>64*1024)throw new Error('frame too large');
    if(buf.length<p+dl.value)return null;
    const data=buf.slice(p,p+dl.value);p+=dl.value;
    const frame={type:buf[0],priority:buf[1]&3,stream:stream.value,addr,data};
    this.buf=buf.slice(p);return frame;}
}
export function parseAddr(addr){
  const m=/^\[(.+)\]:(\d+)$/.exec(addr)||/^(.+):(\d+)$/.exec(addr);
  if(!m)throw new Error('bad addr');const port=Number(m[2]);
  if(!(port>0&&port<65536))throw new Error('bad port');
  return{hostname:m[1],port};
}
