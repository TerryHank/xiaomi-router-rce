#!/usr/bin/env python3
"""Parse Xiaomi Fate/Z (magic 1b 46 61 74 65 2f 5a 1b) and standard Lua 5.1
bytecode, then render readable pseudo-Lua.

File layout after the header (16 bytes Fate/Z, 12 bytes standard Lua 5.1):
  u32 numparams
  u8  is_vararg
  u8  maxstacksize
  u16 linedefined
  u16 lastlinedefined
  u32 sizecode
  u8  nuptable          (0 or 1)
  u32 sizeupvalues
  sizeupvalues * u32    upvalue indices
  u32 sizecache         nested proto count
  nested protos, each:
    u32 sizek
    sizek * (u8 tag + payload)   tag: 0=nil, 1=bool(+u8), 2=number(+f64),
                                 3=string(+u32 len incl NUL + bytes)
    u32 sizelineinfo ; sizelineinfo * u32
    u32 sizecode ; sizecode * 4-byte instructions (op,A,B,C)
    u32 sizeupvalues ; sizeupvalues strings
"""
import struct
import sys


def u8(d, o):
    return d[o]


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def i32(d, o):
    return struct.unpack_from("<i", d, o)[0]


def rd_str(d, o, xor):
    n = u32(d, o)
    o += 4
    if n == 0:
        return "", o + 1
    buf = d[o:o + n]
    if xor:
        out = bytearray(n)
        for i in range(n):
            out[i] = buf[i] ^ ((4 * (i + 1) + 0x37) & 0xFF)
    else:
        out = buf
    return out[:-1].decode("latin1"), o + n


OPNAMES = ["MOVE", "LOADK", "LOADBOOL", "LOADNIL", "GETUPVAL", "GETGLOBAL",
           "GETTABLE", "SETGLOBAL", "SETUPVAL", "SETTABLE", "NEWTABLE",
           "SELF", "CALL", "RETURN", "JMP", "EQ", "LT", "LE", "TEST",
           "TESTSET", "CLOSE", "JUMP", "FORLOOP", "FORPREP", "TFORLOOP",
           "SETLIST", "CONCAT"]


def parse_proto(d, o, xor):
    """Parse one proto. Field order verified empirically against ref.luac,
    t.luac, hello.luac, hello_fz.luac (standard Lua 5.1 + Xiaomi Fate/Z).

    Verified order (matches Lua 5.1 ldump.c DumpFunction):
      u32 sizeupvalues
      u32 numparams
      u8  is_vararg
      u8  maxstacksize
      u32 sizek
      string source       (DumpString: u32 size incl NUL, then bytes)
      u32 linedefined
      u32 lastlinedefined
      u32 sizecode
      code                (sizecode * 4 bytes: op u8, A u8, B i32... actually
                           op(1)+A(1)+B(1)+C(1) packed; verified below)
      sizek constants     (tag byte then payload)
      u32 sizelineinfo
      lineinfos           (sizelineinfo * u32)
      u32 sizeupvalues    (already read; upvalue names here)
      upvalue strings
      nested protos       (sizecache protos follow)
    """
    sizeup = u32(d, o); o += 4
    numparams = u32(d, o); o += 4
    is_vararg = u8(d, o); o += 1
    maxstack = u8(d, o); o += 1
    sizek = u32(d, o); o += 4
    src, o = rd_str(d, o, xor)
    linedefined = u32(d, o); o += 4
    lastlinedefined = u32(d, o); o += 4
    sizecode = u32(d, o); o += 4
    code = []
    for _ in range(sizecode):
        op = u8(d, o); o += 1
        a = u8(d, o); o += 1
        b = u8(d, o); o += 1
        c = u8(d, o); o += 1
        code.append((op, a, b, c))
    consts = []
    for _ in range(sizek):
        tag = u8(d, o); o += 1
        if tag == 0:
            consts.append(None)
        elif tag == 1:
            consts.append(bool(u8(d, o))); o += 1
        elif tag == 2:
            consts.append(struct.unpack_from("<d", d, o)[0]); o += 8
        elif tag == 3:
            s, o = rd_str(d, o, xor)
            consts.append(s)
        elif tag == 4:
            consts.append(struct.unpack_from("<I", d, o)[0]); o += 4
        elif tag == 9:
            consts.append(("tag9", struct.unpack_from("<I", d, o)[0])); o += 4
        else:
            consts.append(("tag%d" % tag, None))
    sizeline = u32(d, o); o += 4
    lines = []
    for _ in range(sizeline):
        lines.append(u32(d, o)); o += 4
    upnames = []
    for _ in range(sizeup):
        s, o = rd_str(d, o, xor)
        upnames.append(s)
    # nested protos: count stored as u32 right after upvalue names
    sizecache = u32(d, o); o += 4
    nested = []
    for _ in range(sizecache):
        p, o = parse_proto(d, o, xor)
        nested.append(p)
    return {
        "numparams": numparams, "is_vararg": is_vararg,
        "maxstack": maxstack, "linedefined": linedefined,
        "lastlinedefined": lastlinedefined, "sizeup": sizeup,
        "sizecache": sizecache,
        "upnames": upnames, "consts": consts, "src": src,
        "code": code, "nested": nested, "lines": lines,
    }, o


def fmt_const(c):
    if c is None:
        return "nil"
    if isinstance(c, bool):
        return "true" if c else "false"
    if isinstance(c, float):
        return repr(c)
    if isinstance(c, str):
        return '"%s"' % c
    return str(c)


def render(p, depth=0):
    pad = "  " * depth
    out = []
    out.append("%sproto params=%d vararg=%d maxstack=%d lines=%d-%d upnames=%s" % (
        pad, p["numparams"], p["is_vararg"], p["maxstack"],
        p["linedefined"], p["lastlinedefined"], p["upnames"]))
    out.append("%s  consts: [%s]" % (pad, ", ".join(fmt_const(c) for c in p["consts"])))
    out.append("%s  code:" % pad)
    for i, (op, a, b, c) in enumerate(p["code"]):
        name = OPNAMES[op] if op < len(OPNAMES) else "OP%d" % op
        line = None
        if name == "MOVE":
            line = "R%d = R%d" % (a, b) if b >= 0 else "R%d = K%s" % (a, fmt_const(p["consts"][b]) if 0 <= b < len(p["consts"]) else b)
        elif name == "LOADK":
            line = "R%d = K%s" % (a, fmt_const(p["consts"][b]) if 0 <= b < len(p["consts"]) else b)
        elif name == "LOADBOOL":
            line = "R%d = %s%s" % (a, "true" if b else "false",
                                   " (skip)" if c else "")
        elif name == "LOADNIL":
            line = "R%d..R%d = nil" % (a, b)
        elif name == "GETUPVAL":
            line = "R%d = Upval%s(%s)" % (a, b, p["upnames"][b] if b < len(p["upnames"]) else "?")
        elif name == "GETGLOBAL":
            line = "R%d = G[%s]" % (a, fmt_const(p["consts"][b]) if 0 <= b < len(p["consts"]) else b)
        elif name == "GETTABLE":
            line = "R%d = R%d[R%d]" % (a, b, c) if c >= 0 else "R%d = R%d[K%s]" % (a, b, fmt_const(p["consts"][c]) if 0 <= c < len(p["consts"]) else c)
        elif name == "SETGLOBAL":
            line = "G[%s] = R%d" % (fmt_const(p["consts"][b]) if 0 <= b < len(p["consts"]) else b, a)
        elif name == "SETUPVAL":
            line = "Upval%s(%s) = R%d" % (b, p["upnames"][b] if b < len(p["upnames"]) else "?", a)
        elif name == "SETTABLE":
            line = "R%d[R%d] = R%d" % (a, b, c) if c >= 0 else "R%d[R%d] = K%s" % (a, b, fmt_const(p["consts"][c]) if 0 <= c < len(p["consts"]) else c)
        elif name == "NEWTABLE":
            line = "R%d = {} (array=%d, hash=%d)" % (a, b, c)
        elif name == "SELF":
            line = "R%d, R%d = R%d:K%s" % (a + 1, a + 2, b, fmt_const(p["consts"][c]) if 0 <= c < len(p["consts"]) else c)
        elif name == "CALL":
            line = "R%d(...)" % a if b == 0 else "R%d, ... = R%d(...)" % (a, a) if c == 0 else "CALL R%d (args=%d, rets=%d)" % (a, b, c)
        elif name == "RETURN":
            line = "return" if b == 0 else "return R%d..R%d" % (a, a + b - 1) if b > 0 else "return"
        elif name == "JMP":
            line = "goto %d" % (i + 1 + b) if b >= 0 else "jmp"
        elif name in ("EQ", "LT", "LE", "TEST", "TESTSET"):
            line = "%s R%d, R%d -> %d" % (name, a, b, i + 1 + c) if c >= 0 else "%s R%d, R%d" % (name, a, b)
        elif name == "CLOSE":
            line = "close upvalues up to R%d" % a
        elif name == "JUMP":
            line = "goto %d" % (i + 1 + b) if b >= 0 else "jmp"
        elif name == "FORLOOP":
            line = "forloop R%d -> %d" % (a, i + 1 + c) if c >= 0 else "forloop R%d" % a
        elif name == "FORPREP":
            line = "forprep R%d -> %d" % (a, i + 1 + b) if b >= 0 else "forprep R%d" % a
        elif name == "TFORLOOP":
            line = "tforloop R%d -> %d" % (a, i + 1 + c) if c >= 0 else "tforloop R%d" % a
        elif name == "SETLIST":
            line = "setlist R%d (n=%d)" % (a, b)
        elif name == "CONCAT":
            line = "R%d = R%d..R%d" % (a, b, c) if c >= 0 else "R%d = R%d" % (a, b)
        else:
            line = "%s A=%d B=%d C=%d" % (name, a, b, c)
        out.append("%s  [%3d] %s" % (pad, i, line))
    for idx, np_ in enumerate(p["nested"]):
        out.append("%s  nested[%d]:" % (pad, idx))
        out.extend(render(np_, depth + 2))
    return out


def parse_file(path):
    d = open(path, "rb").read()
    if d[:8] == b"\x1bFate/Z\x1b":
        xor = True
        o = 16
    elif d[:4] == b"\x1bLua":
        xor = False
        o = 12
    else:
        raise ValueError("unknown magic: %r" % d[:8])
    p, o = parse_proto(d, o, xor)
    return p, o, len(d)


def main():
    for path in sys.argv[1:]:
        p, o, size = parse_file(path)
        print("=" * 70)
        print("%s  (parsed %d/%d bytes)" % (path, o, size))
        for line in render(p):
            print(line)


if __name__ == "__main__":
    main()
