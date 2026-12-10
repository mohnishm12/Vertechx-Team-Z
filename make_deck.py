"""Builds GhostPaper_pitch.pptx. Run: python make_deck.py [screenshot.jpg]"""
import sys
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.util import Inches, Pt

BG, TXT, DIM, ACC, OK = (RGBColor.from_string(x) for x in ("0B0E14", "E6E9F2", "8B93A7", "6EA8FF", "3DDC97"))
prs = Presentation(); prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)

def slide(title, lines=(), note=""):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    s.background.fill.solid(); s.background.fill.fore_color.rgb = BG
    tb = s.shapes.add_textbox(Inches(0.7), Inches(0.5), Inches(12), Inches(1.2)).text_frame
    tb.word_wrap = True; r = tb.paragraphs[0].add_run(); r.text = title
    r.font.size, r.font.bold, r.font.color.rgb = Pt(36), True, TXT
    if lines:
        body = s.shapes.add_textbox(Inches(0.7), Inches(1.8), Inches(12), Inches(5.2)).text_frame; body.word_wrap = True
        for i, line in enumerate(lines):
            p = body.paragraphs[0] if i == 0 else body.add_paragraph(); p.space_after = Pt(12)
            head, _, rest = line.partition("|")
            a = p.add_run(); a.text = head; a.font.size, a.font.bold, a.font.color.rgb = Pt(22), True, ACC if rest else TXT
            if rest: b = p.add_run(); b.text = "  " + rest; b.font.size, b.font.color.rgb = Pt(20), TXT
    if note:
        n = s.shapes.add_textbox(Inches(0.7), Inches(6.7), Inches(12), Inches(0.6)).text_frame
        r = n.paragraphs[0].add_run(); r.text = note; r.font.size, r.font.color.rgb = Pt(14), DIM
    return s

slide("GHOST PAPER", ["One leaked paper should not cancel the exam for every student.",
                      "Secure, traceable exam papers for 500 centres, including the 100 that are offline."],
      "ASTRA 2026 · VertechX14 · Cybersecurity")
slide("The problem", ["Same paper everywhere|one leak and nobody can tell where it came from.",
                      "Insiders|setters and staff see papers early.",
                      "Bad connectivity|20% of centres are offline at release time.",
                      "Messy leaks|edited, partial, mixed or invented questions mislead investigators."])
slide("How it works", ["1. Seal|500 distinct, equally hard papers, sealed and delivered days ahead.",
                       "2. Release|only at exam time, only when 3 of 5 trustees hand in their key shares.",
                       "3. Unlock offline|a 105-byte code fits in one SMS; the centre unlocks with no internet.",
                       "4. Detect|a leak is matched to the centre whose paper it came from, with a confidence score."])
slide("Measured, not promised", ["Fairness|every paper within half a mark of the others at every ability level.",
                                 "Release code|105 bytes (limit 200).",
                                 "Leak of 2 questions|right centre first 82%, in top 3 100%.",
                                 "Leak of 3+ questions|right centre first 98-100%, even with edits and invented lines.",
                                 "Mixed leak from two centres|both found."],
      "Simulated on a synthetic 3,000-question bank. Organisers' real bank loads from CSV.")
slide("Attacked before we showed it", ["24 of 24 attacks blocked|our suite plus an independent attacker pass.",
                                       "Server break-in before exam|no master key or trustee shares on the server.",
                                       "Stolen or forged release code|useless without that centre's own secret.",
                                       "Swapped paper|rejected against the published fingerprint.",
                                       "Forged invisible marks|accuse nobody (0 of 20)."])
shot = sys.argv[1] if len(sys.argv) > 1 else None
s = slide("Live demo", [] if shot else ["http://localhost:8000"])
if shot: s.shapes.add_picture(shot, Inches(2.2), Inches(1.5), height=Inches(5.6))
slide("What we do not claim", ["3 colluding trustees|could open early; the public time-lock fix is designed, not wired in.",
                               "Whoever runs setup|can read the papers. Run it offline.",
                               "Photos after opening|no software stops that; marks die if retyped.",
                               "Attribution|names a copy, never a person."],
      "Declared trust: at least 3 of 5 trustees honest before exam time; server clock correct; centre secrets kept.")
slide("Ghost Paper", ["A leak becomes one centre's problem, not every student's.",
                      "Python · FastAPI · AES-GCM · Ed25519 · Shamir 3-of-5 · Merkle proofs"])
prs.save("GhostPaper_pitch.pptx"); print("saved GhostPaper_pitch.pptx,", len(prs.slides._sldIdLst), "slides")
