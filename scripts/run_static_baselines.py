#!/usr/bin/env python3
import argparse, json, os, re, shutil, subprocess, tempfile, time
import xml.etree.ElementTree as ET
from pathlib import Path

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

LANG_EXT = {"c":".c","cpp":".cpp","c++":".cpp","java":".java","csharp":".cs","c#":".cs","cs":".cs"}
SEMGREP_SUPPORTED = set(LANG_EXT)
CPPCHECK_SUPPORTED = {"c","cpp","c++"}
CPPCHECK_INVALID_IDS = {"syntaxError","preprocessorErrorDirective","internalAstError","cppcheckError"}
CPPCHECK_IGNORE_IDS = {"missingInclude","missingIncludeSystem","unmatchedSuppression","checkersReport","toomanyconfigs"}

def norm_lang(x): return str(x or "").strip().lower()
def csvset(x): return {v.strip().lower() for v in x.split(",") if v.strip()}

def load_rows(path, limit=0):
    rows=[]
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
                if limit and len(rows)>=limit: break
    return rows

def load_done(path):
    done=set()
    if not path.exists(): return done
    with path.open(encoding="utf-8") as f:
        for line in f:
            try:
                r=json.loads(line)
                if r.get("id"): done.add(r["id"])
            except: pass
    return done

def wrap_code(lang, code, mode):
    if mode=="none" or lang in {"c","cpp","c++"}: return code
    s=(code or "").lstrip()
    if re.match(r"^(package\s+|import\s+|namespace\s+|(?:public\s+|private\s+|protected\s+|internal\s+|static\s+|abstract\s+|sealed\s+)*(?:class|interface|enum|record|struct)\b)", s, re.I):
        return code
    if lang=="java": return "class JulietSyntheticWrapper {\n"+code+"\n}\n"
    if lang in {"csharp","c#","cs"}: return "class JulietSyntheticWrapper {\n"+code+"\n}\n"
    return code

def run_cmd(cmd, timeout):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, check=False)

def prepare_files(batch, analyzer, tempdir, wrap_mode):
    fmap={}
    supported = SEMGREP_SUPPORTED if analyzer=="semgrep" else CPPCHECK_SUPPORTED
    for idx, ex in batch:
        lang=norm_lang(ex.get("language"))
        if lang not in supported: continue
        ext=LANG_EXT[lang]
        fn=f"s{idx:06d}{ext}"
        p=tempdir/fn
        code=ex.get("code_clean","") or ""
        if analyzer=="semgrep": code=wrap_code(lang, code, wrap_mode)
        p.write_text(code, encoding="utf-8")
        meta={"id":ex.get("id"),"language":ex.get("language"),"cwe":ex.get("cwe"),
              "label":int(ex.get("label",0)),"filename":fn}
        fmap[fn]=meta
        fmap[str(p)]=meta
        try: fmap[str(p.resolve())]=meta
        except: pass
    return fmap

def resolve_meta(path, fmap):
    if not path: return None
    for k in (path, os.path.basename(path)):
        if k in fmap: return fmap[k]
    try:
        k=str(Path(path).resolve())
        if k in fmap: return fmap[k]
    except: pass
    return None

def semgrep_scan(args, fmap, tempdir):
    unique={m["id"]:m for m in fmap.values()}
    out={sid:{"status":"ok","findings":[],"errors":[]} for sid in unique}
    if not out: return out
    cmd=[args.semgrep_bin,"scan","--config",args.semgrep_config,"--json","--metrics=off",
         "--no-git-ignore",str(tempdir)]
    t0=time.time()
    try: cp=run_cmd(cmd,args.timeout_s)
    except subprocess.TimeoutExpired:
        for d in out.values():
            d["status"]="tool_error"; d["errors"].append({"type":"timeout","message":"Semgrep timeout"})
        return out
    try: data=json.loads(cp.stdout or "{}")
    except Exception as e:
        for d in out.values():
            d["status"]="tool_error"; d["errors"].append({"type":"invalid_json","message":str(e),"stderr":(cp.stderr or "")[:3000]})
        return out

    for r in data.get("results",[]) or []:
        m=resolve_meta(r.get("path",""),fmap)
        if not m: continue
        extra=r.get("extra") or {}
        out[m["id"]]["findings"].append({
            "rule_id":r.get("check_id"),
            "severity":str(extra.get("severity") or "").upper(),
            "message":extra.get("message"),
            "path":r.get("path"),
            "start":r.get("start"),
            "end":r.get("end"),
            "metadata":extra.get("metadata") or {}
        })

    for e in data.get("errors",[]) or []:
        m=resolve_meta(e.get("path") or e.get("file") or "",fmap)
        et=str(e.get("type") or e.get("error_type") or "semgrep_error")
        msg=e.get("message") or e.get("long_msg") or str(e)
        if m:
            out[m["id"]]["errors"].append({"type":et,"message":msg})
            low=(et+" "+str(msg)).lower()
            if any(x in low for x in ("parse","syntax","lex")): out[m["id"]]["status"]="parse_error"

    for d in out.values():
        d["tool_returncode"]=cp.returncode
        d["tool_elapsed_s"]=round(time.time()-t0,3)
    return out

def cppcheck_scan(args, fmap, tempdir):
    unique={m["id"]:m for m in fmap.values()}
    out={sid:{"status":"ok","findings":[],"errors":[]} for sid in unique}
    if not out: return out
    cmd=[args.cppcheck_bin,"--xml","--xml-version=2",f"--enable={args.cppcheck_enable}",
         "--suppress=missingInclude","--suppress=missingIncludeSystem","--quiet",str(tempdir)]
    if args.cppcheck_inconclusive: cmd.insert(-1,"--inconclusive")
    t0=time.time()
    try: cp=run_cmd(cmd,args.timeout_s)
    except subprocess.TimeoutExpired:
        for d in out.values():
            d["status"]="tool_error"; d["errors"].append({"type":"timeout","message":"Cppcheck timeout"})
        return out
    try: root=ET.fromstring(cp.stderr or "")
    except Exception as e:
        for d in out.values():
            d["status"]="tool_error"; d["errors"].append({"type":"invalid_xml","message":str(e),"stderr":(cp.stderr or "")[:3000]})
        return out
    accepted=csvset(args.cppcheck_positive_severities)
    node=root.find("errors")
    if node is not None:
        for e in node.findall("error"):
            eid=e.attrib.get("id",""); sev=e.attrib.get("severity","").lower()
            locmeta=None; locobj=None
            for loc in e.findall("location"):
                locmeta=resolve_meta(loc.attrib.get("file",""),fmap)
                if locmeta:
                    locobj={"path":loc.attrib.get("file"),"line":int(loc.attrib.get("line","0") or 0),
                            "column":int(loc.attrib.get("column","0") or 0),"info":loc.attrib.get("info")}
                    break
            if not locmeta or eid in CPPCHECK_IGNORE_IDS: continue
            issue={"rule_id":eid,"severity":sev,"message":e.attrib.get("msg"),
                   "verbose":e.attrib.get("verbose"),"location":locobj}
            if eid in CPPCHECK_INVALID_IDS:
                out[locmeta["id"]]["status"]="parse_error"; out[locmeta["id"]]["errors"].append(issue)
            elif sev in accepted:
                out[locmeta["id"]]["findings"].append(issue)
    for d in out.values():
        d["tool_returncode"]=cp.returncode
        d["tool_elapsed_s"]=round(time.time()-t0,3)
    return out

def write_results(path, analyzer, batch, results, args):
    done=load_done(path); c={"written":0,"yes":0,"no":0,"invalid":0}
    supported=SEMGREP_SUPPORTED if analyzer=="semgrep" else CPPCHECK_SUPPORTED
    with path.open("a",encoding="utf-8") as f:
        for _,ex in batch:
            sid=ex.get("id"); lang=norm_lang(ex.get("language"))
            if lang not in supported or sid in done: continue
            r=results.get(sid,{"status":"tool_error","findings":[],"errors":[{"message":"missing analyzer result"}]})
            status=r.get("status","ok"); findings=r.get("findings",[]); errors=r.get("errors",[])
            pred=("YES" if findings else "NO") if status=="ok" else None
            c["written"]+=1
            c["yes" if pred=="YES" else "no" if pred=="NO" else "invalid"]+=1
            model=f"semgrep:{args.semgrep_config}" if analyzer=="semgrep" else f"cppcheck:{args.cppcheck_enable}"
            raw=("FINDINGS: "+", ".join(str(x.get("rule_id")) for x in findings[:20])) if pred=="YES" else \
                "NO_FINDINGS" if pred=="NO" else "ANALYZER_INVALID: "+"; ".join(str(x.get("message",x)) for x in errors[:5])
            rec={"id":sid,"language":ex.get("language"),"cwe":ex.get("cwe"),"label":int(ex.get("label",0)),
                 "provider":"static_analyzer","model":model,"pred":pred,"raw_response":raw,
                 "analysis_status":status,"analyzer":analyzer,"analyzer_findings":findings,
                 "analyzer_errors":errors,"finding_count":len(findings),"source_representation":"code_clean",
                 "wrapper_mode":args.wrap_mode if analyzer=="semgrep" else "none"}
            f.write(json.dumps(rec,ensure_ascii=False)+"\n"); done.add(sid)
    return c

def summarize(path):
    s={"records":0,"yes":0,"no":0,"invalid":0}
    if not path.exists(): return s
    with path.open(encoding="utf-8") as f:
        for line in f:
            try:r=json.loads(line)
            except:continue
            s["records"]+=1
            p=r.get("pred")
            s["yes" if p=="YES" else "no" if p=="NO" else "invalid"]+=1
    return s

def preflight(args):
    for name,exe in (("Semgrep",args.semgrep_bin),("Cppcheck",args.cppcheck_bin)):
        p=shutil.which(exe)
        print(f"{name}: {p or 'NOT FOUND'}")
        if p:
            cp=run_cmd([exe,"--version"],30)
            print((cp.stdout or cp.stderr).strip().splitlines()[0])

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument(
        "--dataset",
        default=str(REPO_ROOT / "dataset" / "juliet_paired_sanitized.jsonl"),
    )
    ap.add_argument(
        "--outdir",
        default=str(REPO_ROOT / "predictions" / "static"),
    )
    ap.add_argument("--analyzer",choices=["both","semgrep","cppcheck"],default="both")
    ap.add_argument("--batch_size",type=int,default=500)
    ap.add_argument("--limit",type=int,default=0)
    ap.add_argument("--timeout_s",type=int,default=900)
    ap.add_argument("--semgrep_bin",default="semgrep")
    ap.add_argument("--semgrep_config",default="p/security-audit")
    ap.add_argument("--wrap_mode",choices=["auto","none"],default="auto")
    ap.add_argument("--cppcheck_bin",default="cppcheck")
    ap.add_argument("--cppcheck_enable",default="warning")
    ap.add_argument("--cppcheck_positive_severities",default="error,warning")
    ap.add_argument("--cppcheck_inconclusive",action="store_true")
    ap.add_argument("--keep_temp",action="store_true")
    ap.add_argument("--preflight",action="store_true")
    args=ap.parse_args()

    if args.preflight: preflight(args); return
    dataset=Path(args.dataset); outdir=Path(args.outdir)
    if not dataset.exists(): raise SystemExit(f"Dataset not found: {dataset}")
    if args.analyzer in ("both","semgrep") and not shutil.which(args.semgrep_bin):
        raise SystemExit("Semgrep not found. Install it, then run --preflight.")
    if args.analyzer in ("both","cppcheck") and not shutil.which(args.cppcheck_bin):
        raise SystemExit("Cppcheck not found. Install it, then run --preflight.")
    rows=load_rows(dataset,args.limit); outdir.mkdir(parents=True,exist_ok=True)
    analyzers=["semgrep","cppcheck"] if args.analyzer=="both" else [args.analyzer]
    outputs={"semgrep":outdir/"preds_semgrep_paired_all.jsonl",
             "cppcheck":outdir/"preds_cppcheck_paired_c_cpp.jsonl"}

    print(f"Loaded {len(rows):,} dataset rows")
    for analyzer in analyzers:
        path=outputs[analyzer]; done=load_done(path)
        supported=SEMGREP_SUPPORTED if analyzer=="semgrep" else CPPCHECK_SUPPORTED
        pending=[(i,x) for i,x in enumerate(rows) if norm_lang(x.get("language")) in supported and x.get("id") not in done]
        print(f"\n{analyzer}: pending={len(pending):,}, output={path}")
        total=(len(pending)+args.batch_size-1)//args.batch_size
        for off in range(0,len(pending),args.batch_size):
            batch=pending[off:off+args.batch_size]
            td=Path(tempfile.mkdtemp(prefix=f"juliet_{analyzer}_"))
            try:
                fmap=prepare_files(batch,analyzer,td,args.wrap_mode)
                results=semgrep_scan(args,fmap,td) if analyzer=="semgrep" else cppcheck_scan(args,fmap,td)
                c=write_results(path,analyzer,batch,results,args)
                print(f"[{analyzer}] {off//args.batch_size+1}/{total}: wrote={c['written']} YES={c['yes']} NO={c['no']} invalid={c['invalid']}",flush=True)
            finally:
                if args.keep_temp: print("kept temp:",td)
                else: shutil.rmtree(td,ignore_errors=True)
        print("summary:", summarize(path))
    print("\nDone.")

if __name__=="__main__":
    main()
