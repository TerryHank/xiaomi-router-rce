import sys,struct

d=open(sys.argv[1],"rb").read()

def dec(o,ln,keyfn):
    return bytes((d[o+i]^keyfn(i))&0xFF for i in range(ln))

def readable(s):
    if len(s)<5: return 0
    pr=sum(1 for b in s if 32<=b<127)
    letters=sum(1 for b in s if (65<=b<=90) or (97<=b<=122))
    return pr*2+letters

# candidate key functions
keys={
 "a": lambda i:(4*(i+1)+0x37)&0xFF,
 "b": lambda i:(4*i+0x37)&0xFF,
 "c": lambda i:((i+1)<<2)^0x37,
 "d": lambda i:(i*4+0x37)&0xFF,
 "e": lambda i:(i+0x37)&0xFF,
 "f": lambda i:(4*(i)&0xFF)^0x37,
 "g": lambda i:(0x37+4*i)&0xFF,
 "h": lambda i:(i+1)*4&0xFF,
 "i": lambda i:(i^0x37)&0xFF,
 "j": lambda i:(4*(i+1))&0xFF^0x37,
 "k": lambda i:(0x37^((i+1)*4))&0xFF,
 "l": lambda i:(i*4)^0x37&0xFF,
}

best=None;bestscore=-1
for name,kf in keys.items():
    strs=[]
    score=0
    for o in range(len(d)-5):
        ln=struct.unpack_from("<I",d,o)[0]
        if 4<=ln<=200 and o+4+ln<=len(d):
            s=dec(o+4,ln,kf)
            s=s[:-1] if s[-1:]==b"\x00" else s
            if len(s)>=5 and all(32<=b<127 for b in s):
                strs.append(s.decode("latin1")); score+=readable(s)
    if score>bestscore:
        bestscore=score;best=(name,kf,strs)

name,kf,strs=best
print("best key=%s score=%d nstrings=%d"%(name,bestscore,len(strs)))
# dedup preserve order
seen=set();out=[]
for s in strs:
    if s not in seen: seen.add(s);out.append(s)
for s in sorted(out,key=len,reverse=True)[:80]:
    print(s)
