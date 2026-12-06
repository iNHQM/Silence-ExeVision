from common import *
import struct

def analyze(target):
    b=read_bytes(target)
    if len(b)<64 or b[:2]!=b'MZ': raise ValueError('Not a DOS/PE executable.')
    off=struct.unpack_from('<I',b,60)[0]
    if off+24>len(b) or b[off:off+4]!=b'PE\x00\x00': raise ValueError('Invalid PE signature.')
    machine,count,ts,_,_,opt,flags=struct.unpack_from('<HHIIIHH',b,off+4)
    start=off+24+opt
    if count>96 or start+count*40>len(b): raise ValueError('Invalid PE section table.')
    sections=[]
    for i in range(count):
        q=start+i*40; name=b[q:q+8].rstrip(b'\0').decode('ascii','replace'); vs,va,size,ptr=struct.unpack_from('<IIII',b,q+8)
        valid=ptr+size<=len(b); sections.append({'name':name,'raw_bytes':size,'virtual_bytes':vs,'bounds_valid':valid,'entropy':entropy(b[ptr:ptr+size]) if valid else None})
    return result({'Architecture':{0x14c:'x86',0x8664:'x64',0xaa64:'ARM64'}.get(machine,hex(machine)),'Sections':count,'SHA256':digest(b)['sha256']},{'Section table':sections,'COFF timestamp':ts,'Characteristics':hex(flags)},['Static header parser only; imports, signatures and runtime behavior are not verified.'])

if __name__ == "__main__":
    raise SystemExit(cli('ExeVision', 'Target EXE or DLL', analyze, optional=False, secret=False))
