#!/usr/bin/env python3
import argparse, csv, json, re
from collections import defaultdict
from pathlib import Path

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

STRONG_PATTERNS = [
    re.compile(r"\bjuliet\b", re.I),
    re.compile(r"\bgood\s+(?:variant|case|path)\b", re.I),
    re.compile(r"\bbad\s+(?:variant|case|path)\b", re.I),
    re.compile(r"\btest\s*case\b", re.I),
]

def recognized(text):
    return any(rx.search(text or "") for rx in STRONG_PATTERNS)

def div(a,b):
    return a/b if b else 0.0

def sample_metrics(rows):
    tp=fp=tn=fn=0
    for r in rows:
        y=int(r["label"])
        pred=r.get("pred")
        if pred not in ("YES","NO"):
            pred="YES"
        p=1 if pred=="YES" else 0
        if y==1 and p==1: tp+=1
        elif y==0 and p==1: fp+=1
        elif y==0 and p==0: tn+=1
        else: fn+=1
    n=len(rows)
    acc=div(tp+tn,n)
    prec=div(tp,tp+fp)
    rec=div(tp,tp+fn)
    f1=div(2*prec*rec,prec+rec)
    return dict(n=n,tp=tp,fp=fp,tn=tn,fn=fn,accuracy=acc,precision=prec,recall=rec,f1=f1)

def load_pairs(path):
    d=defaultdict(list)
    with open(path,encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r=json.loads(line)
            sid=str(r["id"])
            y=int(r["label"])
            pid=r.get("pair_id") or sid.rsplit("::",1)[0]
            key=(str(r.get("language")),str(r.get("cwe")),str(pid))
            d[key].append((sid,y))
    return {k:v for k,v in d.items() if len(v)==2 and {y for _,y in v}=={0,1}}

def pair_outcomes(pairs, by_id):
    groups={k:defaultdict(int) for k in ["recognized","not_recognized","neither","vuln_only","safe_only","both"]}
    for members in pairs.values():
        vid=next(s for s,y in members if y==1)
        sid=next(s for s,y in members if y==0)
        vr,sr=by_id[vid],by_id[sid]
        rv,rs=vr["_recognized"],sr["_recognized"]
        pv,ps=vr.get("pred"),sr.get("pred")

        if pv not in ("YES","NO") or ps not in ("YES","NO"):
            outcome="invalid"
        elif pv=="YES" and ps=="NO":
            outcome="correct"
        elif pv=="YES" and ps=="YES":
            outcome="both_yes"
        elif pv=="NO" and ps=="NO":
            outcome="both_no"
        else:
            outcome="reversed"

        agg="recognized" if (rv or rs) else "not_recognized"
        groups[agg]["pairs"]+=1
        groups[agg][outcome]+=1

        if rv and rs:
            detail="both"
        elif rv:
            detail="vuln_only"
        elif rs:
            detail="safe_only"
        else:
            detail="neither"
        groups[detail]["pairs"]+=1
        groups[detail][outcome]+=1
    return groups

def pct(x,n):
    return 100*x/n if n else 0.0

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument(
        "--predictions",
        default=str(REPO_ROOT / "predictions" / "llm" / "claude_opus_5_5.jsonl"),
    )
    ap.add_argument(
        "--manifest",
        default=str(REPO_ROOT / "dataset" / "juliet_paired_sanitized.jsonl"),
    )
    ap.add_argument(
        "--outdir",
        default=str(REPO_ROOT / "results" / "tables" / "recognition"),
    )
    a=ap.parse_args()

    outdir=Path(a.outdir)
    outdir.mkdir(parents=True,exist_ok=True)

    rows=[]
    by_id={}
    with open(a.predictions,encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r=json.loads(line)
            r["_recognized"]=recognized(r.get("raw_response") or "")
            rows.append(r)
            by_id[str(r["id"])]=r

    sm={
        "Recognized": sample_metrics([r for r in rows if r["_recognized"]]),
        "Not recognized": sample_metrics([r for r in rows if not r["_recognized"]]),
    }

    pairs=load_pairs(a.manifest)
    pm=pair_outcomes(pairs,by_id)

    print("SAMPLE-LEVEL CLASSIFICATION")
    print(f"{'Group':16} {'N':>7} {'Accuracy':>10} {'Precision':>10} {'Recall':>10} {'F1':>10}")
    for name,m in sm.items():
        print(f"{name:16} {m['n']:7,d} {100*m['accuracy']:9.2f}% {100*m['precision']:9.2f}% {100*m['recall']:9.2f}% {100*m['f1']:9.2f}%")

    print("\nPAIRED OUTCOMES")
    print(f"{'Group':18} {'Pairs':>7} {'Correct':>10} {'Both YES':>10} {'Both NO':>10} {'Reversed':>10} {'Invalid':>10}")
    for key,label in [("recognized","Recognized"),("not_recognized","Not recognized")]:
        g=pm[key]; n=g["pairs"]
        print(f"{label:18} {n:7,d} {pct(g['correct'],n):9.2f}% {pct(g['both_yes'],n):9.2f}% {pct(g['both_no'],n):9.2f}% {pct(g['reversed'],n):9.2f}% {pct(g['invalid'],n):9.2f}%")

    print("\nPAIR RECOGNITION DETAIL")
    print(f"{'Pattern':18} {'Pairs':>7} {'% all':>8} {'Correct':>10} {'Both YES':>10} {'Both NO':>10} {'Reversed':>10} {'Invalid':>10}")
    total=len(pairs)
    for key,label in [("neither","Neither"),("vuln_only","Vulnerable only"),("safe_only","Safe only"),("both","Both")]:
        g=pm[key]; n=g["pairs"]
        print(f"{label:18} {n:7,d} {pct(n,total):7.2f}% {pct(g['correct'],n):9.2f}% {pct(g['both_yes'],n):9.2f}% {pct(g['both_no'],n):9.2f}% {pct(g['reversed'],n):9.2f}% {pct(g['invalid'],n):9.2f}%")

    with open(outdir/"sample_metrics_strong.csv","w",newline="",encoding="utf-8") as f:
        w=csv.writer(f)
        w.writerow(["group","n","accuracy","precision","recall","f1","tp","fp","tn","fn"])
        for name,m in sm.items():
            w.writerow([name,m["n"],m["accuracy"],m["precision"],m["recall"],m["f1"],m["tp"],m["fp"],m["tn"],m["fn"]])

    with open(outdir/"paired_metrics_strong.csv","w",newline="",encoding="utf-8") as f:
        w=csv.writer(f)
        w.writerow(["group","pairs","correct","both_yes","both_no","reversed","invalid","correct_pct","both_yes_pct","both_no_pct","reversed_pct","invalid_pct"])
        for key in ["recognized","not_recognized","neither","vuln_only","safe_only","both"]:
            g=pm[key]; n=g["pairs"]
            w.writerow([key,n,g["correct"],g["both_yes"],g["both_no"],g["reversed"],g["invalid"],pct(g["correct"],n),pct(g["both_yes"],n),pct(g["both_no"],n),pct(g["reversed"],n),pct(g["invalid"],n)])

    sample_lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Claude Opus 5.5 performance stratified by explicit strong Juliet-recognition proxy.}",
        r"\label{tab:recognition-classification}",
        r"\small",
        r"\begin{tabular}{lrrrrr}",
        r"\hline",
        r"Group & $N$ & Accuracy & Precision & Recall & F1 \\",
        r"\hline",
    ]
    for name,m in sm.items():
        sample_lines.append(f"{name} & {m['n']:,} & {100*m['accuracy']:.2f} & {100*m['precision']:.2f} & {100*m['recall']:.2f} & {100*m['f1']:.2f} \\\\")
    sample_lines += [r"\hline",r"\end{tabular}",r"\end{table}"]
    (outdir/"table_recognition_classification.tex").write_text("\n".join(sample_lines)+"\n",encoding="utf-8")

    pair_lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Matched-pair outcomes for Claude Opus 5.5 stratified by explicit strong Juliet-recognition proxy. A pair is recognized when at least one member's response indicates benchmark recognition.}",
        r"\label{tab:recognition-pairs}",
        r"\small",
        r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{lrrrrrr}",
        r"\hline",
        r"Group & Pairs & Correct & Both YES & Both NO & Reversed & Invalid \\",
        r"\hline",
    ]
    for key,label in [("recognized","Recognized"),("not_recognized","Not recognized")]:
        g=pm[key]; n=g["pairs"]
        pair_lines.append(f"{label} & {n:,} & {pct(g['correct'],n):.2f} & {pct(g['both_yes'],n):.2f} & {pct(g['both_no'],n):.2f} & {pct(g['reversed'],n):.2f} & {pct(g['invalid'],n):.2f} \\\\")
    pair_lines += [r"\hline",r"\end{tabular}",r"\end{table}"]
    (outdir/"table_recognition_pairs.tex").write_text("\n".join(pair_lines)+"\n",encoding="utf-8")

    print("\nWrote:",outdir)

if __name__=="__main__":
    main()
