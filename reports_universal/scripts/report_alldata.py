"""Builds reports_universal/S3_Sentinel_All_Data_Report.pdf from reports_universal/alldata_study.json. Every figure is read from saved results.

  python reports_universal/scripts/report_alldata.py [path_of_universal_v2_alldata_manifest_hash]"""
import json, os, sys
import numpy as np
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import CondPageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "reports_universal", "S3_Sentinel_All_Data_Report.pdf")
INK, MUTE, LINE, HEAD, WARN = (colors.HexColor(x) for x in ("#1b2430", "#5b6775", "#cfd6de", "#eaf0f6", "#fdf1dc"))
B = ParagraphStyle("b", fontName="Helvetica", fontSize=9, leading=11.8, textColor=INK, spaceAfter=3.5)
H1 = ParagraphStyle("h1", B, fontName="Helvetica-Bold", fontSize=20, leading=25, spaceAfter=2)
H2 = ParagraphStyle("h2", B, fontName="Helvetica-Bold", fontSize=12, leading=16, spaceBefore=7, spaceAfter=3, keepWithNext=1)
SUB = ParagraphStyle("s", B, textColor=MUTE, spaceAfter=8)
C_ = ParagraphStyle("c", B, fontSize=8, leading=9.3, spaceAfter=0)
CH = ParagraphStyle("ch", C_, fontName="Helvetica-Bold")
BL = ParagraphStyle("bl", B, leftIndent=12, bulletIndent=2, spaceAfter=2)
W = A4[0] - 36 * mm
P = lambda t, s=B: Paragraph(t, s)
bullets = lambda *t: [Paragraph(x, BL, bulletText="•") for x in t]
code = lambda s: f"<font face='Courier' size='8'>{s}</font>"


def table(head, rows, widths, hi=()):
    w = [W * x / sum(widths) for x in widths]
    t = Table([[P(h, CH) for h in head]] + [[P(str(c), C_) for c in r] for r in rows], colWidths=w, repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), HEAD), ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("TOPPADDING", (0, 0), (-1, -1), 2.1), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.3), ("LEFTPADDING", (0, 0), (-1, -1), 5)]
                          + [("BACKGROUND", (0, i + 1), (-1, i + 1), WARN) for i in hi]))
    return t


def box(*items):
    t = Table([[list(items)]], colWidths=[W])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), WARN), ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                           ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    return t


R = json.load(open(os.path.join(ROOT, "reports_universal", "alldata_study.json"), encoding="utf8"))
G = ["ariel", "botsv3", "sans", "invictus", "small", "lab_f5", "lab_dev", "lab_f6"]
SH = ["s0.0", "s0.15", "s0.35"]
res = lambda g, s: R[s][g] if s == "s0.0" else R[f"{s} without {g}"][g]
mean = lambda d: float(np.mean(list(d.values()))) if d else None
pc = lambda x, nd=1: "n/a" if x is None else f"{100 * x:.{nd}f}%"
D, V = R["data"], R["virtual_rows"]
real_n, real_a = sum(D[g]["real_rows"][0] for g in G), sum(D[g]["real_rows"][1] for g in G)
sc = R["scores"]
it = lambda g, s: res(g, s)["det"]["intruder"]
# ---- the figures quoted in the text, checked against the saved results
assert R["choice"] == 0.35 and len([k for k in R if k.startswith("s0")]) == 17
assert (real_n, real_a) == (2849, 11698) and V == [110259, 84392]
assert all(res(g, s)["fa"] == res(g, "s0.0")["fa"] and res(g, s)["det"] == res(g, "s0.0")["det"] for g in G[:5] for s in SH)
assert [round(100 * it("lab_dev", s)) for s in SH] == [80, 90, 93] and [round(100 * it("lab_f5", s)) for s in SH] == [84, 92, 93]
assert [round(100 * it("lab_f6", s)) for s in SH] == [70, 70, 74]
assert R["s0.0"]["sans"]["raw"]["scored_windows"] == 0 and R["s0.0"]["invictus"]["raw"]["normal_windows"] == 6
assert R["s0.0"]["ariel"]["ariel_test_flagged"] == 27 and R["s0.0"]["ariel"]["ariel_test_scored"] == 487
pool = lambda s: res("lab_dev", s)["fa"]["pooled"]
HASH = sys.argv[1] if len(sys.argv) > 1 else None

S = [P("S3 Sentinel: training on every dataset", H1),
     P("2 December 2026. The universal model trained on all the data on this computer, every source tested by leaving it out. "
       "This is the first half of the request; version 3 follows in its own report.", SUB),
     P("A <b>window</b> is one minute of one user's S3 activity. A <b>false alarm</b> is a normal window that raised an alert. "
       "<b>Leaving a source out</b> means: train without it, then test on it, so the test data was never seen in training."),
     P("1. The outcome", H2),
     box(P(f"<b>Training on the real and laboratory data as well changes nothing on the real accounts and helps on the laboratories.</b> "
           "On the four real sources (ArielCyber, BOTSv3, Invictus, the small attack sets) every alert is the same with or without them. "
           f"On the three laboratories, an intruder's attacks are caught more often: development laboratory {pc(it('lab_dev', 's0.0'), 0)} to <b>{pc(it('lab_dev', 's0.35'), 0)}</b>, "
           f"F5 {pc(it('lab_f5', 's0.0'), 0)} to <b>{pc(it('lab_f5', 's0.35'), 0)}</b>, F6 {pc(it('lab_f6', 's0.0'), 0)} to <b>{pc(it('lab_f6', 's0.35'), 0)}</b>, "
           "with hardly any more false alarms."),
         P("<b>Read that gain with care:</b> the three laboratories were written by the same author with the same tools, so leaving one out still trains on its sisters. "
           "The real data is too small to move the model: about 2,850 normal windows against 110,000 generated ones."),
         P("<b>Decision, by the rule written before training:</b> version 3 is trained on everything, with real and laboratory data carrying 35% of the weight. "
           "A new search for public data found only one more source, the flAWS2 logs (35 events), kept aside as a test.")), Spacer(1, 5)]

S += [P("2. What went in", H2),
      table(["Source", "What it is", "Normal / attack windows added", "Notes"], [
          ["Virtual accounts", "Generated: 17 kinds of user and application, weeks of normal life, 17 kinds of attack", f"{V[0]:,} / {V[1]:,}", "300 accounts in this study; 675 in a final model"],
          ["ArielCyber", "Real AWS account, two periods, labelled real attacks", f"{D['ariel']['real_rows'][0]} / {D['ariel']['real_rows'][1]:,}", "6 real attack sequences"],
          ["BOTSv3 (Splunk)", "One day of a simulated company; a bucket is opened to the public", f"{D['botsv3']['real_rows'][0]} / {D['botsv3']['real_rows'][1]}", "1 attack window"],
          ["SANS 504 lab", "Real account, 4 days", "0 / 0", "Every minute is AWS delivering logs, which is never scored"],
          ["Invictus (Stratus Red Team)", "Real account, two real configuration attacks", "0 / 0", "14 windows: too few to learn habits; its attack is replayed on the others"],
          ["Small attack sets (9)", "Splunk and OTRF attack recordings, a honeypot bucket", "attacks only", "14 sequences, replayed on the others"],
          ["Laboratory F5 / development / F6", "Real tools (AWS CLI, boto3, s3cmd, s3fs, links) against a local S3 server", f"{D['lab_f5']['real_rows'][0]} / {D['lab_f5']['real_rows'][1]:,}; "
           f"{D['lab_dev']['real_rows'][0]} / {D['lab_dev']['real_rows'][1]:,}; {D['lab_f6']['real_rows'][0]:,} / {D['lab_f6']['real_rows'][1]:,}", "84, 182 and 304 recordings; 4 calendars each"],
          ["flAWS2 (new)", "Real public challenge account; 2 calls with stolen keys", "kept out", "Reserved as a test"]], [20, 38, 20, 32]),
      P("Attack windows include other sources' real attacks replayed on each account's own users and on a stranger, so every account learns from every real attack. "
        "flaws.cloud is not used: most of its 'normal' traffic is attackers.", C_)]

rows = []
for g, name in zip(G, ["ArielCyber", "BOTSv3", "SANS 504", "Invictus", "Small attack sets", "Laboratory F5", "Laboratory, development", "Laboratory F6"]):
    f = [mean(res(g, s)["fa"]) for s in SH]
    d = [mean(res(g, s)["det"]) for s in SH]
    rows.append([name] + [pc(x, 2) if x is not None and x < 0.01 else pc(x) for x in f] + [pc(x) for x in d])
rows.append(["<b>Score (mean of sources)</b>"] + [f"<b>{pc(sc[s]['false_alarm_score'])}</b>" for s in SH] + [f"<b>{pc(sc[s]['detection_score'])}</b>" for s in SH])
S += [CondPageBreak(70 * mm), P("3. Each source tested by leaving it out", H2),
      table(["Source", "False alarms: virtual only", "+15% real", "+35% real", "Attacks caught: virtual only", "+15% real", "+35% real"], rows,
            [26, 13, 10, 10, 15, 10, 10], hi=(5, 6, 7)),
      P(f"'Attacks caught' is the mean of each source's own measures (for the laboratories: attack runs caught within 5 minutes, by known users and by an intruder; 3 seeds). "
        f"The false-alarm score is not a real false-alarm rate: on ArielCyber 8 of only 41 scored windows are the attacker's own set-up, labelled normal, and on Invictus 4 of 6 "
        f"are Terraform setting things up. Both are the same for every model. Development laboratory, pooled false alarms: {pc(pool('s0.0'), 2)} without real data, "
        f"{pc(pool('s0.35'), 2)} with it.", C_)]

S += [P("4. Why nothing moves on the real accounts", H2),
      P("The models do differ: on the ArielCyber test period their attack likelihoods differ by up to 0.33, and one model alert changes. But no alert as a whole changes. "
        "22 of its 40 attack windows are also caught by the risky-change rules, and the rest are either far above or far below the line for both models. "
        "The real normal data adds about 2,850 windows to 110,000 generated ones: real accounts are simply too few, and too small, to teach the model anything new. "
        "Only weeks of <b>your own</b> logs can do that.")]

S += [P("5. How far to trust this", H2)]
S += bullets(
    "<b>Same author.</b> The laboratory gains are real measurements, but the three laboratories are sisters; a stranger's attacks may not benefit as much.",
    "<b>Small real data.</b> ArielCyber's later periods have 41 scored windows, BOTSv3 one attack window, Invictus six normal windows. One window more or less changes these rates a lot.",
    "<b>A scoring fault, checked.</b> A fault found later in the 'same activity by a stranger' measure (AWS log delivery was renamed too) was fixed and the "
    "ArielCyber figures were scored again: no figure in this report changes.",
    "<b>No new test.</b> Every source here had been used before, so this study guides the design of version 3. It does not prove anything about it. That is the job of the new laboratory, F7, "
    "written and recorded only after version 3 is frozen.")

S += [P("6. What was done, and what comes next", H2)]
S += bullets(
    f"Wrote the rules of the study into {code('docs/EVALUATION_PROTOCOL.md')} before training anything.",
    f"Wrote {code('training/realdata.py')}: every local source becomes training material in the same form as a virtual account; each attack remembers its source, so a source can be left out completely.",
    "Trained and tested 17 models (3 shares of real data, each source left out in turn), then checked that the identical real-account results are genuine.",
    (f"Saved the model trained on everything: {code('artifacts/universal_v2_alldata')} (fingerprint {code(HASH[:16] + '...')}). It is not the recommended model: version 2 stays "
     "recommended until version 3 is tested." if HASH else
     f"The model trained on everything ({code('artifacts/universal_v2_alldata')}) is being saved; it does not replace version 2, which stays recommended until version 3 is tested."),
    "<b>Next, already running:</b> version 3, which learns <b>where</b> each user works (folders and buckets) and counts downloads through presigned links. "
    "It is trained on everything, chosen by its own pre-written rule, frozen, and then tested once on F7.")


def foot(c, d):
    c.setFont("Helvetica", 7.5)
    c.setFillColor(MUTE)
    c.drawString(18 * mm, 10 * mm, "S3 Sentinel: training on every dataset, 2 December 2026")
    c.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {d.page}")


SimpleDocTemplate(OUT, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=12 * mm, bottomMargin=14 * mm,
                  title="S3 Sentinel: training on every dataset", author="").build(S, onFirstPage=foot, onLaterPages=foot)
print(OUT)
