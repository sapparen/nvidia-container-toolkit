#!/usr/bin/env python3
from __future__ import annotations
import argparse, hashlib, json, re, subprocess, sys
from pathlib import Path

COMMIT="f6913565e860631c94879f463d0f3e0a7e7da9e2"
TREE="41bde4f89e3a91b4c6a177fccd262e871cce4f09"
ROOTS=("src/common/sdk/nvidia/inc/ctrl","src/nvidia/generated","src/nvidia/src/kernel","src/nvidia/arch/nvalloc/unix","src/nvidia/interface")
EXT={".c",".h",".cc",".cpp"}
SINK=re.compile(r"(?i)\b(?:memcpy|memmove|portMemCopy(?:From|To)?User|portMemCopy|os_memcpy_(?:from|to)_user|copy_(?:from|to)_user|FINN_MEMZERO|portMemAlloc|os_alloc_mem|NV_KMALLOC|NV_KZALLOC|\w*(?:read|write|map|unmap|import|export)\w*)\s*\(")
CONVERT=re.compile(r"\b(?:NvP64_VALUE|KERNEL_POINTER_FROM_NvP64)\s*\(")
PRIV=re.compile(r"\b(?:RS_PRIV_LEVEL_[A-Z0-9_]+|NVOC_EXPORTED_METHOD_FLAG_[A-Z0-9_]+|SEC_PRIV_[A-Z0-9_]+)\b")
COUNT=re.compile(r"(?i)(?:size|count|length|len|num|bytes|offset|pitch|pages?|entries|elements|capacity)")

def git(root,*a): return subprocess.check_output(["git","-C",str(root),*a],text=True).strip()
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def lineno(s,p): return s.count("\n",0,p)+1

def files(root):
    seen=set()
    for r in ROOTS:
        b=root/r
        if not b.exists(): continue
        for p in b.rglob("*"):
            if p.is_file() and p.suffix in EXT and p not in seen:
                seen.add(p); yield p

def mask(s):
    o=list(s); i=0; st="c"
    while i<len(s):
        c=s[i]; n=s[i+1] if i+1<len(s) else ""
        if st=="c":
            if c=="/" and n=="*": o[i]=o[i+1]=" "; st="b"; i+=2; continue
            if c=="/" and n=="/": o[i]=o[i+1]=" "; st="l"; i+=2; continue
            if c=='"': o[i]=" "; st="s"
            elif c=="'": o[i]=" "; st="q"
        elif st=="b":
            if c=="*" and n=="/": o[i]=o[i+1]=" "; st="c"; i+=2; continue
            if c!="\n": o[i]=" "
        elif st=="l":
            if c=="\n": st="c"
            else: o[i]=" "
        else:
            if c=="\\":
                o[i]=" ";
                if i+1<len(s) and s[i+1]!="\n": o[i+1]=" "
                i+=2; continue
            if (st=="s" and c=='"') or (st=="q" and c=="'"): o[i]=" "; st="c"
            elif c!="\n": o[i]=" "
        i+=1
    return "".join(o)

def close_brace(s,p):
    d=0
    for i in range(p,len(s)):
        if s[i]=="{": d+=1
        elif s[i]=="}":
            d-=1
            if d==0: return i
    return None

def command(name):
    for x in ("_PARAMS","_PARAMETERS"):
        if name.endswith(x): name=name[:-len(x)]; break
    return name if "_CTRL_CMD_" in name else name.replace("_CTRL_","_CTRL_CMD_",1)

def direction(prefix):
    q=prefix.lower(); a="[in]" in q or "in/out" in q or "inout" in q; b="[out]" in q or "in/out" in q or "inout" in q
    return "inout" if a and b else "in" if a else "out" if b else "unknown"

def parse_structs(path,text):
    m=mask(text); out=[]
    for x in re.finditer(r"\btypedef\s+struct(?:\s+\w+)?\s*\{",m):
        op=m.find("{",x.start(),x.end()); cl=close_brace(m,op)
        if cl is None: continue
        nm=re.match(r"\s*(\w+)\s*;",m[cl+1:cl+250])
        if not nm: continue
        name=nm.group(1)
        if not re.match(r"NV[A-Z0-9_]+_CTRL_.*_(?:PARAMS|PARAMETERS)$",name): continue
        body=text[op+1:cl]
        if "NvP64" not in body: continue
        ls=body.splitlines(); base=lineno(text,op+1); counts=[]
        for l in ls:
            if "NvP64" in l: continue
            y=re.search(r"\b(?:NvU8|NvU16|NvU32|NvU64|NvS32|NvS64|NvLength|NvBool)\s+(\w+)",l)
            if y and COUNT.search(y.group(1)): counts.append(y.group(1))
        fs=[]
        for i,l in enumerate(ls):
            if "NvP64" not in l: continue
            dec=l.strip()
            if ";" not in dec:
                for z in ls[i+1:i+4]:
                    dec+=" "+z.strip()
                    if ";" in z: break
            y=re.search(r"\bNvP64\s+(\w+)",dec) or re.search(r"NV_DECLARE_ALIGNED\s*\(\s*NvP64\s+(\w+)",dec)
            if not y: continue
            fs.append({"name":y.group(1),"line":base+i,"declaration":dec,"direction":direction("\n".join(ls[max(0,i-8):i+1])),"counts":counts[:12]})
        if fs: out.append({"name":name,"command":command(name),"header":path,"line":lineno(text,x.start()),"fields":fs})
    return out

def ctx(text,pos,r=20):
    ls=text.splitlines(); i=text.count("\n",0,pos); lo=max(0,i-r); hi=min(len(ls),i+r+1)
    return "\n".join(f"{j+1:6d}: {ls[j]}" for j in range(lo,hi))

def occurrences(text,tok,n=8):
    return [m.start() for m in list(re.finditer(r"\b"+re.escape(tok)+r"\b",text))[:n]]

def case_ctx(text,cmd):
    m=re.search(r"\bcase\s+"+re.escape(cmd)+r"\s*:",text)
    if not m: return ""
    n=re.search(r"\n\s*case\s+[A-Z0-9_]+\s*:",text[m.end():]); e=m.end()+(n.start() if n else 6000)
    return text[m.start():min(e,m.start()+7000,len(text))].strip()

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("checkout",type=Path); ap.add_argument("--top",type=int,default=180); a=ap.parse_args(); root=a.checkout.resolve()
    commit=git(root,"rev-parse","HEAD"); tree=git(root,"rev-parse","HEAD^{tree}")
    if (commit,tree)!=(COMMIT,TREE): print("FATAL identity",commit,tree,file=sys.stderr); return 3
    data={}
    for p in files(root):
        try: data[str(p.relative_to(root))]=p.read_text(errors="replace")
        except OSError: pass
    alltext="\n".join(data.values()); rec=[]
    for p,t in data.items():
        if p.startswith("src/common/sdk/nvidia/inc/ctrl/"): rec+=parse_structs(p,t)
    emb=data.get("src/nvidia/src/kernel/rmapi/embedded_param_copy.c","")
    generated={p:t for p,t in data.items() if p.startswith("src/nvidia/generated/") and p.endswith(".c")}
    impl={p:t for p,t in data.items() if p.endswith((".c",".cc",".cpp")) and not p.startswith("src/nvidia/generated/") and "g_finn_rm_api.c" not in p}
    for r in rec:
        r["command_exists"]=bool(re.search(r"\b"+re.escape(r["command"])+r"\b",alltext))
        hls=data[r["header"]].splitlines(); around="\n".join(hls[max(0,r["line"]-25):r["line"]+15]); r["deprecated"]="deprecated" in around.lower()
        ec=case_ctx(emb,r["command"]); r["embedded_copy"]=bool(ec); r["embedded_context"]=ec[:7000]
        dc=[]; marks=set()
        for p,t in generated.items():
            for pos in occurrences(t,r["command"],6):
                z=ctx(t,pos,18); dc.append("FILE="+p+"\n"+z); marks.update(PRIV.findall(z))
        r["dispatch_contexts"]=dc[:12]; r["privilege_markers"]=sorted(marks)
        names="|".join(re.escape(f["name"]) for f in r["fields"]); direct=[]; sink=False
        patt=re.compile(r"(?:NvP64_VALUE|KERNEL_POINTER_FROM_NvP64)\s*\([^\n;]{0,240}->(?:"+names+r")\b")
        for p,t in impl.items():
            if r["name"] not in t: continue
            for y in list(patt.finditer(t))[:8]:
                z=ctx(t,y.start(),45); direct.append("FILE="+p+"\n"+z); sink|=bool(SINK.search(z))
            if len(direct)>=12: break
        r["direct_contexts"]=direct[:12]; r["direct_pointer_use"]=bool(direct); r["sink_near_pointer"]=sink
        disp="\n".join(dc); r["internal_hint"]=bool(re.search(r"(?i)(internal|RS_PRIV_LEVEL_KERNEL|privileged|admin|superuser|root[_ -]?only)",disp)); r["user_hint"]="RS_PRIV_LEVEL_USER" in disp
        s=3+8*r["direct_pointer_use"]+7*sink+5*(not r["embedded_copy"])-2*r["embedded_copy"]+4*r["user_hint"]-7*r["internal_hint"]+2*any(f["direction"] in ("in","inout") for f in r["fields"])+any(f["direction"] in ("out","inout") for f in r["fields"])+2*any(f["counts"] for f in r["fields"])-2*r["deprecated"]
        r["score"]=int(s); r["reasons"]=[x for ok,x in [(r["command_exists"],"command"),(r["direct_pointer_use"],"direct-pointer"),(sink,"sink"),(not r["embedded_copy"],"no-embedded-copy"),(r["user_hint"],"user-dispatch"),(r["internal_hint"],"internal-hint"),(r["deprecated"],"deprecated")] if ok]
    rec.sort(key=lambda x:(-x["score"],x["command"],x["name"]))
    payload={"schema":"R620_RM_P64_MATRIX_V1","commit":commit,"tree":tree,"files":len(data),"records":rec}
    js=json.dumps(payload,indent=2,sort_keys=True)+"\n"; Path("rm-p64-matrix.json").write_text(js)
    cols=["score","command","name","header","fields","embedded_copy","direct_pointer_use","sink_near_pointer","user_hint","internal_hint","privilege_markers","reasons"]
    rows=["\t".join(cols)]
    for r in rec: rows.append("\t".join([str(r["score"]),r["command"],r["name"],f'{r["header"]}:{r["line"]}',",".join(f["name"] for f in r["fields"]),str(r["embedded_copy"]),str(r["direct_pointer_use"]),str(r["sink_near_pointer"]),str(r["user_hint"]),str(r["internal_hint"]),",".join(r["privilege_markers"]),",".join(r["reasons"]) ]))
    tsv="\n".join(rows)+"\n"; Path("rm-p64-matrix.tsv").write_text(tsv)
    d=["R620_RM_P64_MATRIX_V1",f"COMMIT={commit}",f"TREE={tree}",f"FILES={len(data)}",f"RECORDS={len(rec)}","NOTE=Static discovery only; no candidate is a validated vulnerability."]
    for i,r in enumerate(rec[:a.top],1):
        d += ["",f'===== {i} SCORE={r["score"]} COMMAND={r["command"]} PARAMS={r["name"]} =====',f'HEADER={r["header"]}:{r["line"]}',"FIELDS="+json.dumps(r["fields"],sort_keys=True),f'FLAGS=embedded:{r["embedded_copy"]},direct:{r["direct_pointer_use"]},sink:{r["sink_near_pointer"]},user:{r["user_hint"]},internal:{r["internal_hint"]},deprecated:{r["deprecated"]}',"PRIV="+",".join(r["privilege_markers"]),"REASONS="+",".join(r["reasons"])]
        if r["embedded_context"]: d += ["--- EMBEDDED ---",r["embedded_context"]]
        for z in r["dispatch_contexts"][:3]: d += ["--- DISPATCH ---",z]
        for z in r["direct_contexts"][:3]: d += ["--- DIRECT ---",z]
    det="\n".join(d)+"\n"; Path("rm-p64-details.txt").write_text(det)
    print("R620_RM_P64_MATRIX_V1"); print("COMMIT="+commit); print("TREE="+tree); print("RECORDS="+str(len(rec))); print("DIRECT="+str(sum(x["direct_pointer_use"] for x in rec))); print("SINK="+str(sum(x["sink_near_pointer"] for x in rec))); print("NO_EMBEDDED="+str(sum(not x["embedded_copy"] for x in rec))); print("HIGH_GE_15="+str(sum(x["score"]>=15 for x in rec))); print("JSON_SHA256="+sha(js)); print("TSV_SHA256="+sha(tsv)); print("DETAILS_SHA256="+sha(det)); print("TOP20")
    for r in rec[:20]: print(f'{r["score"]}\t{r["command"]}\t{r["name"]}\tembedded={r["embedded_copy"]}\tdirect={r["direct_pointer_use"]}\tsink={r["sink_near_pointer"]}\tuser={r["user_hint"]}\tinternal={r["internal_hint"]}')
    print("MATRIX_COMPLETE"); return 0
if __name__=="__main__": raise SystemExit(main())
