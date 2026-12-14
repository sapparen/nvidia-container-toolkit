#!/usr/bin/env python3
"""Deterministic one-field mutations around an ELF64 __nv_relfatbin section."""
from __future__ import annotations
import argparse, hashlib, json, struct
from pathlib import Path


def sha(b: bytes) -> str: return hashlib.sha256(b).hexdigest()

def cstr(b: bytes, o: int) -> str:
    if not 0 <= o < len(b): return "<invalid>"
    e = b.find(b"\0", o)
    return b[o:(len(b) if e < 0 else e)].decode("utf-8", "replace")

def patch(b: bytes, o: int, w: int, v: int, field: str):
    if o < 0 or o + w > len(b): raise ValueError((o, w, len(b)))
    before = int.from_bytes(b[o:o+w], "little"); v &= (1 << (8*w)) - 1
    x = bytearray(b); x[o:o+w] = v.to_bytes(w, "little")
    return bytes(x), {"field": field, "offset": o, "width": w, "before": before, "after": v}

def parse(b: bytes):
    if len(b) < 64 or b[:6] != b"\x7fELF\x02\x01": raise ValueError("ELF64 little-endian required")
    shoff, entsz, n, names_i = struct.unpack_from("<Q10xHHH", b, 40)
    if entsz < 64 or not n or shoff + entsz*n > len(b) or names_i >= n: raise ValueError("bad section table")
    hs=[]
    for i in range(n):
        o=shoff+i*entsz; v=struct.unpack_from("<IIQQQQIIQQ", b, o)
        hs.append(dict(index=i,header_offset=o,sh_name=v[0],sh_type=v[1],sh_flags=v[2],sh_addr=v[3],sh_offset=v[4],sh_size=v[5],sh_link=v[6],sh_info=v[7],sh_addralign=v[8],sh_entsize=v[9]))
    nh=hs[names_i]; names=b[nh["sh_offset"]:nh["sh_offset"]+nh["sh_size"]]
    for h in hs: h["name"]=cstr(names,h["sh_name"])
    m=[h for h in hs if h["name"]=="__nv_relfatbin"]
    if len(m)!=1 or m[0]["sh_offset"]+m[0]["sh_size"]>len(b): raise ValueError("one bounded __nv_relfatbin required")
    return dict(e_shoff=shoff,e_shentsize=entsz,e_shnum=n,e_shstrndx=names_i,target=m[0])

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--object",type=Path,required=True); ap.add_argument("--out",type=Path,required=True); a=ap.parse_args()
    base=a.object.read_bytes(); p=parse(base); t=p["target"]; rs=int(t["sh_offset"]); rz=int(t["sh_size"]); re=rs+rz
    a.out.mkdir(parents=True,exist_ok=True); manifest=[]; seen=set(); idx=10
    def emit(name,data,cat,changes):
        if name in seen: raise ValueError(name)
        seen.add(name); (a.out/name).write_bytes(data); manifest.append(dict(name=name,category=cat,size=len(data),sha256=sha(data),changes=changes))
    def one(prefix,cat,field,o,w,values):
        nonlocal idx
        for v in values:
            data,ch=patch(base,o,w,v,field); emit(f"{idx:03d}-{prefix}-{v:x}.o",data,cat,[ch]); idx+=1
    emit("000-baseline-relocptx.o",base,"positive-control",[])
    cuts={0,1,4,16,63,64,max(0,rs-1),rs,rs+1,rs+15,rs+16,max(0,re-1),re,max(0,p["e_shoff"]-1),p["e_shoff"],max(0,len(base)-1)}
    for n in sorted(x for x in cuts if 0<=x<=len(base)):
        emit(f"{idx:03d}-truncate-{n}.o",base[:n],"matched-negative-truncation",[{"operation":"truncate","before_size":len(base),"after_size":n}]); idx+=1
    for f,o,w,vals in [
        ("e_shoff",40,8,[len(base)-1,len(base),len(base)+1,2**64-1]),("e_shentsize",58,2,[0,1,63,65,0xffff]),
        ("e_shnum",60,2,[0,1,0xffff]),("e_shstrndx",62,2,[0,0xffff])]: one("elf-"+f,"elf-section-table-single-field",f,o,w,vals)
    ho=int(t["header_offset"])
    for f,r,w,vals in [
        ("sh_name",0,4,[0,0xffffffff]),("sh_type",4,4,[0,1,8,0xffffffff]),("sh_flags",8,8,[0,1,2**64-1]),
        ("sh_offset",24,8,[0,len(base)-1,len(base),len(base)+1,2**64-1]),
        ("sh_size",32,8,[0,1,max(0,rz-1),rz+1,len(base),2**64-1]),("sh_link",40,4,[1,0xffffffff]),
        ("sh_info",44,4,[1,0xffffffff]),("sh_addralign",48,8,[0,1,3,2**64-1]),("sh_entsize",56,8,[1,2**64-1])]:
        one("section-"+f,"relfatbin-section-header-single-field","__nv_relfatbin."+f,ho+r,w,vals)
    for f,r,w,vals in [
        ("magic",0,4,[0,0xba55ed51,0xffffffff]),("version",4,2,[0,2,0xffff]),("header_size",6,2,[0,1,15,17,0xffff]),
        ("data_size",8,8,[0,1,max(0,rz-17),max(0,rz-16),max(0,rz-15),rz,rz+1,2**64-1])]:
        one("wrapper-"+f,"relfatbin-wrapper-single-field","relfatbin_wrapper."+f,rs+r,w,vals)
    for f,r,w,vals in [
        ("kind",16,2,[0,1,3,0xffff]),("version_flags",18,2,[0,1,0xffff]),("header_size",20,4,[0,1,63,64,65,0xffffffff]),
        ("payload_size",24,8,[0,1,rz,rz+1,2**64-1]),("aux_size",32,8,[0,1,rz,2**64-1]),
        ("field_40",40,8,[0,1,2**64-1]),("field_48",48,8,[0,1,2**64-1])]:
        if rs+r+w<=re: one("entry-"+f,"relfatbin-entry-single-field","relfatbin_entry."+f,rs+r,w,vals)
    for r in (0,1,4,6,8,15,16,18,20,24,32,40,48,max(0,rz-1)):
        o=rs+r
        if o>=re: continue
        x=bytearray(base); before=x[o]; x[o]^=1
        emit(f"{idx:03d}-bitflip-rel-{r}.o",bytes(x),"relfatbin-byte-bitflip",[{"operation":"xor","offset":o,"relative_offset":r,"before":before,"after":x[o],"mask":1}]); idx+=1
    meta=dict(source=str(a.object),source_size=len(base),source_sha256=sha(base),elf={k:p[k] for k in ("e_shoff","e_shentsize","e_shnum","e_shstrndx")},target_section=t,case_count=len(manifest))
    (a.out/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
    (a.out/"baseline-metadata.json").write_text(json.dumps(meta,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"cases":len(manifest),"metadata":meta},sort_keys=True))
    return 0
if __name__=="__main__": raise SystemExit(main())
