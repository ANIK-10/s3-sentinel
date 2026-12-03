"""DEV rig for the universal model. Never loads a final test (docs/EVALUATION_PROTOCOL.md) and never loads ariel_test."""
import os,sys,json,time,pickle,warnings; warnings.simplefilter("ignore"); sys.path.insert(0,os.getcwd())
import numpy as np, collections
from concurrent.futures import ProcessPoolExecutor
from sentinel_core import contract as C
from sentinel_core.model_io import Artifact
from training import universal as U, worlds as W, pipeline as P
from training.evalkit import score_items
S=os.environ["S"]
HELD=("backup","scanner","partner","data_scientist","web_app","analyst")                      # personas the development model never trains on
KNOWN=tuple(k for k in W.PERSONAS if k not in HELD)
POPF=S+"/pop.pkl"
def pop():
    if not os.path.exists(POPF): pickle.dump(U.population(),open(POPF,"wb"))
    return pickle.load(open(POPF,"rb"))
def job(a): return U.account_rows(a[0],a[1],a[3],personas=a[2])
def gen(tag,seeds,feats,personas=None):
    f=f"{S}/rows_{tag}.pkl"
    if os.path.exists(f): return pickle.load(open(f,"rb"))
    with ProcessPoolExecutor(4) as ex: r=[x for x in ex.map(job,[(s,feats,personas,pop()) for s in seeds],chunksize=4) if x]
    pickle.dump(r,open(f,"wb")); return r
def sub(rows,feats): 
    ix=[C.BEHAVIOUR13.index(f) for f in feats]; return [dict(r,Xn=r["Xn"][:,ix],Xa=r["Xa"][:,ix]) for r in rows]
def worlds_eval(arrays,m,rows,detail=False):
    art=Artifact.from_arrays(m,arrays); Xn,wn,Xa,_,_=U.stack_rows(rows); kind=np.concatenate([r["kind"] for r in rows]); by=np.concatenate([r["by"] for r in rows]); pn=np.concatenate([r["pn"] for r in rows])
    f=lambda X:(lambda s,p:((s>=art.threshold(art.budget("if")))|(p>=art.s2_threshold(art.budget("s2"))),p))(art.forest.score(X),art.stage2.proba(X,art.forest.score(X)))
    (fn,ps),(fa,pa)=f(Xn),f(Xa); o={"fpr":float((fn*wn).sum()/wn.sum()),"fpr_row":float(fn.mean()),"recall":float(fa.mean()),"recall_new":float(fa[by=="new"].mean()),"recall_known":float(fa[by!="new"].mean())}; hd=np.concatenate([r["hard"] for r in rows]); o["hard_share"]=float(hd.mean()); o["recall_soft"]=float(fa[~hd].mean()); o["recall_hard"]=float(fa[hd].mean())
    if detail:
        o["kind"]={k:round(float(fa[kind==k].mean()),2) for k in W.ATTACKS}; o["by"]={k:round(float(fa[by==k].mean()),2) for k in sorted(set(by))}; o["fpr_persona"]={k:round(float((fn*wn)[pn==k].sum()/wn[pn==k].sum()),4) for k in sorted(set(pn))}
    return o
def ariel():
    c={x["name"]:x for x in json.load(open("configs/pipeline.json"))["datasets"]}; A=P.load(c["ariel"])[0]
    B=A[A.label==0].sort_values("window_start").reset_index(drop=True); real=P.sequences(A[A.ptype!="anonymous"])
    for n in("splunk_exfil","ec2_proxy_exfil"): real+=P.sequences(P.load(c[n])[0])
    real=[s for s in([w for w in s if w["total"]>=5] for s in real) if s]; return B,real
def ariel_eval(arrays,m,B,real,verbose=False):
    b=np.minimum(np.arange(len(B))*3//len(B),2); R=collections.Counter(); al=[]
    for k in(1,2):
        tr=B[b<k].to_dict("records"); te=B[b==k].to_dict("records"); pm=U.personalise(m,arrays,tr,"x"); art=Artifact.from_arrays(pm,arrays)
        hist=tr[-3000:]; s,_=score_items(art,hist+te); s=s[s.window_start>=te[0]["window_start"]]; R["n"]+=len(s); R["fp"]+=int(s.flagged.sum())
        ren=lambda L:[dict(i,principal="new/"+i["principal"],ptype=i["ptype"]) for i in L]
        s,_=score_items(art,ren(hist+te)); s=s[s.window_start>=te[0]["window_start"]]; R["fpn"]+=int(s.flagged.sum())
        ix=U.Index(hist+te); own=set(pm["baselines"]["principal"]); rng=np.random.default_rng(1); pt={i["principal"]:i["ptype"] for i in te}
        for p in sorted({i["principal"] for i in te}&own):
            f=[i for i in te if i["principal"]==p]
            if len(f)<20: continue
            for q in real:
                sq=[dict(w,flags=w.get("flags") or []) for w in q]
                a,ctx=U.place(sq,p,pt[p],int(f[int(rng.integers(len(f)))]["window_start"]),ix); s,_=score_items(art,ctx); z=s[s.label==1]; R["ak"]+=len(z); R["ck"]+=int(z.flagged.sum())
        for q in real:
            sq=[dict(w,flags=w.get("flags") or []) for w in q]; a,ctx=U.place(sq,"someone/new","iamuser",int(te[int(rng.integers(len(te)))]["window_start"]),ix,False); s,_=score_items(art,ctx); z=s[s.label==1]; R["an"]+=len(z); R["cn"]+=int(z.flagged.sum())
    return {"fpr":R["fp"]/R["n"],"fpr_new":R["fpn"]/R["n"],"known":R["ck"]/R["ak"],"new":R["cn"]/R["an"]}


def line(name, a, m, te, un, B, real, t):
    w1, w2, r = worlds_eval(a, m, te), worlds_eval(a, m, un), ariel_eval(a, m, B, real)
    print(f"{name:24s} seen types: fpr {w1['fpr']:.4f} recall {w1['recall']:.3f} (detectable {w1['recall_soft']:.3f}, in-habit {w1['recall_hard']:.2f} share {w1['hard_share']:.2f}) | unseen types: fpr {w2['fpr']:.4f} recall {w2['recall']:.3f} (det {w2['recall_soft']:.3f}) | ARIEL fpr "
          f"{r['fpr']:.3f} fpr_new {r['fpr_new']:.3f} known {r['known']:.3f} new {r['new']:.3f}  ({time.time()-t:.0f}s)", flush=True)


def ariel_detail(a, m, B, n=10):
    b = np.minimum(np.arange(len(B)) * 3 // len(B), 2)
    for k in (1, 2):
        tr_, te = B[b < k].to_dict("records"), B[b == k].to_dict("records")
        pm = U.personalise(m, a, tr_, "x")
        art = Artifact.from_arrays(pm, a)
        own = set(pm["baselines"]["n"])
        s, X = score_items(art, tr_[-3000:] + te)
        it = sorted(tr_[-3000:] + te, key=lambda i: (int(i["window_start"]), i["principal"]))
        ok = (s.window_start >= te[0]["window_start"]).values
        fl = s[ok & s.flagged.values]
        warm = [p in own for p in fl.principal]
        print("block", k, "flagged", len(fl), "of", int(ok.sum()), "by learned users", sum(warm), "if", int(fl.if_alert.sum()), "s2", int(fl.s2_alert.sum()), "rule", int(fl.rule_alert.sum()),
              dict(collections.Counter(p[-22:] for p in fl.principal)))
        for i in list(fl.index[:n]):
            z = dict(zip(art.feats, np.round(X[i], 2)))
            print("    p", round(s.s2_prob[i], 3), it[i]["principal"][-22:], {c: int(it[i][c]) for c in C.COUNTERS if it[i][c]}, {q: float(v) for q, v in sorted(z.items(), key=lambda x: -abs(x[1]))[:10]})




def who(art,seeds,personas):
    R=collections.defaultdict(lambda:[0,0.0]); ex=collections.defaultdict(list)
    for sd in seeds:
        items,split=W.account(sd,personas=personas); ix=U.Index(items); past=[i for i in items if i["window_start"]<split]
        if len(past)<50: continue
        art.baselines=U.Baselines(U.learn(past,pop())); rng=np.random.default_rng(sd)
        for p,v in ix.by.items():
            f=[i for i in v if i["window_start"]>=split+U.H]
            if not f: continue
            pick=[f[k] for k in rng.choice(len(f),min(len(f),60),replace=False)]; X=U.vectors(pick,ix.history,art.baselines,art.feats); s=art.forest.score(X); pr=art.stage2.proba(X,s); fl=(pr>=art.s2_threshold(1.0))|(s>=art.threshold(.1))
            n=sum(i["window_start"]<split for i in v); k=(f[0]["persona"],"cold" if n<20 else "some<200" if n<200 else "warm"); R[k][0]+=1; R[k][1]+=fl.mean()
            if fl.any() and len(ex[k])<2: j=int(np.argmax(pr)); ex[k].append((round(float(fl.mean()),2),n,round(float(pr[j]),2),{c:int(pick[j][c]) for c in C.COUNTERS if pick[j][c]},{a:round(float(b),1) for a,b in sorted(zip(art.feats,X[j]),key=lambda t:-abs(t[1]))[:10]}))
    for k,(n,t) in sorted(R.items()): print(f"  {k[0]:15s}{k[1]:9s} principals {n:3d}  mean share flagged {t/n:.3f}"); [print("        ",e) for e in ex[k] if t/n>.08]
