import base64
import math
import sys
from pathlib import Path

HERE = Path(__file__).parent
OUT = Path(sys.argv[1])
W, H = 2010, 990
N = "#111622"
SW = 5
INK = "#111111"
BLUE, LBLUE, DBLUE = "#4f8fe8", "#cfe3fb", "#2f6fd6"
YEL, ORA, OR2 = "#ffc845", "#f39c32", "#f5a623"
GRN, RED, TEAL, GREY = "#34b36b", "#ef5b5b", "#1fa59a", "#9aa9bf"
parts = []


def b64(data, mime):
    return f"data:{mime};base64," + base64.b64encode(data).decode()


def gear(cx, cy, ro, ri, n):
    pts = []
    for i in range(n * 4):
        a = 2 * math.pi * i / (n * 4)
        r = ro if i % 4 in (1, 2) else ri
        pts.append(f"{cx + r * math.cos(a):.1f},{cy + r * math.sin(a):.1f}")
    return f'<polygon points="{" ".join(pts)}" fill="{ORA}" stroke="{N}" stroke-width="3.5"/><circle cx="{cx}" cy="{cy}" r="{ri * 0.4:.1f}" fill="#fff" stroke="{N}" stroke-width="3"/>'


def octagon(cx, cy, r):
    return " ".join(f"{cx + r * math.cos(math.pi / 8 + i * math.pi / 4):.1f},{cy + r * math.sin(math.pi / 8 + i * math.pi / 4):.1f}" for i in range(8))


def star(cx, cy, r):
    return " ".join(f"{cx + (r if i % 2 == 0 else r * 0.45) * math.sin(i * math.pi / 5):.1f},{cy - (r if i % 2 == 0 else r * 0.45) * math.cos(i * math.pi / 5):.1f}" for i in range(10))


def bars(row):
    x, out = 28, []
    for w, c in row:
        out.append((x, w, c))
        x += w
    return out


DOC = "M14 6h38l14 14v66a4 4 0 0 1-4 4H14a4 4 0 0 1-4-4V10a4 4 0 0 1 4-4z"
S = f'stroke="{N}" stroke-width="{SW}"'

ICONS = {
    "evid": f'''<path d="M8 28h26l7 7h49a4 4 0 0 1 4 4v45a4 4 0 0 1-4 4H12a4 4 0 0 1-4-4z" fill="{OR2}" {S}/>
<rect x="20" y="12" width="36" height="46" rx="3" fill="#fff" {S}/><path d="M28 24h20M28 33h20M28 42h12" stroke="{BLUE}" stroke-width="4"/>
<path d="M54 14h32a5 5 0 0 1 5 5v18a5 5 0 0 1-5 5H68l-9 8 1-8h-6a5 5 0 0 1-5-5V19a5 5 0 0 1 5-5z" fill="{BLUE}" {S}/>
<circle cx="62" cy="28" r="2.8" fill="#fff"/><circle cx="70" cy="28" r="2.8" fill="#fff"/><circle cx="78" cy="28" r="2.8" fill="#fff"/>
<path d="M4 50h92l-7 35a4 4 0 0 1-4 3H15a4 4 0 0 1-4-3z" fill="{YEL}" {S}/>
<rect x="62" y="60" width="30" height="30" rx="3" fill="#fff" {S}/>
<rect x="67" y="65" width="8" height="8" fill="{N}"/><rect x="79" y="65" width="8" height="8" fill="{N}"/><rect x="67" y="77" width="8" height="8" fill="{N}"/><rect x="80" y="78" width="4" height="4" fill="{N}"/><rect x="84" y="82" width="4" height="4" fill="{N}"/>''',
    "user": f'''<path d="M8 94c0-22 12-32 28-32s28 10 28 32z" fill="{BLUE}" {S}/>
<path d="M28 63l8 10 8-10" fill="#fff" stroke="{N}" stroke-width="3.5"/>
<circle cx="36" cy="40" r="15" fill="#ffd2a6" {S}/>
<path d="M21 39c-1-12 7-18 15-18s16 5 15 18c-5-6-13-7-20-4-4 1-7 3-10 4z" fill="{N}"/>
<path d="M60 6h30a5 5 0 0 1 5 5v22a5 5 0 0 1-5 5H76l-11 9 1-9h-6a5 5 0 0 1-5-5V11a5 5 0 0 1 5-5z" fill="{YEL}" {S}/>
<text x="75" y="31" text-anchor="middle" font-family="Arimo,Arial,sans-serif" font-weight="700" font-size="24" fill="{N}">?</text>''',
    "readers": f'''<path d="{DOC}" fill="#fff" {S}/><path d="M52 6v14h14" fill="#dbe8f8" {S}/>
<rect x="18" y="26" width="38" height="24" rx="2" fill="{LBLUE}" stroke="{N}" stroke-width="3"/>
<path d="M20 48l10-11 7 7 6-5 11 9z" fill="{GRN}" stroke="{N}" stroke-width="2.5"/><circle cx="47" cy="33" r="3.5" fill="{YEL}"/>
<path d="M18 60h28M18 69h18" stroke="{GREY}" stroke-width="4"/>
<line x1="76" y1="76" x2="92" y2="92" stroke="{N}" stroke-width="11"/><line x1="78" y1="78" x2="91" y2="91" stroke="{ORA}" stroke-width="5"/>
<circle cx="64" cy="64" r="18" fill="#eef5ff" stroke="{N}" stroke-width="6"/><path d="M55 60h18M55 68h12" stroke="{TEAL}" stroke-width="4"/>''',
    "extract": f'''<rect x="12" y="12" width="58" height="80" rx="6" fill="{ORA}" {S}/>
<rect x="19" y="20" width="44" height="66" rx="2" fill="#fff" stroke="{N}" stroke-width="3"/>
<rect x="29" y="5" width="24" height="13" rx="3" fill="{GREY}" {S}/>
''' + "".join(f'<rect x="24" y="{y - 4}" width="9" height="9" rx="1.5" fill="{c}" stroke="{N}" stroke-width="2.5"/><path d="M38 {y}h{w}" stroke="{GREY}" stroke-width="4"/>'
              for y, c, w in [(31, GRN, 20), (45, BLUE, 16), (59, YEL, 20), (73, RED, 12)]) + f'''
<g transform="rotate(30 78 54)"><rect x="72" y="18" width="13" height="52" rx="2" fill="{BLUE}" {S}/><rect x="72" y="18" width="13" height="10" fill="{RED}" {S}/><path d="M72 70l6.5 13 6.5-13z" fill="#ffd2a6" {S}/></g>''',
    "facts": f'<path d="M8 8v84" stroke="{N}" stroke-width="5"/>' + "".join(
        f'<path d="M8 {y + 5}h8" stroke="{N}" stroke-width="4"/><rect x="16" y="{y}" width="10" height="10" fill="{N}"/>'
        + "".join(f'<rect x="{x0}" y="{y}" width="{w}" height="10" fill="{c}" stroke="{N}" stroke-width="2.5"/>' for x0, w, c in bars(row))
        for y, row in zip(range(8, 92, 14), [
            [(18, BLUE), (12, TEAL), (30, "#fff")],
            [(24, RED), (16, "#fff"), (14, YEL)],
            [(14, "#fff"), (22, BLUE), (18, ORA)],
            [(30, YEL), (10, RED), (16, "#fff")],
            [(16, TEAL), (26, "#fff"), (12, BLUE)],
            [(22, "#fff"), (14, ORA), (24, TEAL)],
        ])),
    "lock": f'''<path d="M32 46V32a18 18 0 0 1 36 0v14" fill="none" stroke="{N}" stroke-width="11"/>
<path d="M32 46V32a18 18 0 0 1 36 0v14" fill="none" stroke="{GREY}" stroke-width="4"/>
<rect x="16" y="44" width="68" height="48" rx="8" fill="{YEL}" {S}/>
<circle cx="50" cy="63" r="6.5" fill="{N}"/><path d="M46.5 66h7l2 14h-11z" fill="{N}"/>''',
    "judge": f'''<path d="M20 30A38 38 0 0 1 78 22" fill="none" stroke="{N}" stroke-width="12"/><path d="M20 30A38 38 0 0 1 78 22" fill="none" stroke="{TEAL}" stroke-width="6"/>
<path d="M70 10l20 16-22 8z" fill="{TEAL}" stroke="{N}" stroke-width="3.5"/>
<path d="M80 70A38 38 0 0 1 22 78" fill="none" stroke="{N}" stroke-width="12"/><path d="M80 70A38 38 0 0 1 22 78" fill="none" stroke="{TEAL}" stroke-width="6"/>
<path d="M30 90L10 74l22-8z" fill="{TEAL}" stroke="{N}" stroke-width="3.5"/>
<rect x="26" y="28" width="40" height="42" rx="4" fill="{LBLUE}" {S}/>
''' + "".join(f'<circle cx="33" cy="{y}" r="2.8" fill="{N}"/><rect x="38" y="{y - 3}" width="21" height="6" rx="2" fill="#fff" stroke="{N}" stroke-width="2"/>' for y in (39, 49, 59)) + gear(68, 68, 15, 11, 8),
    "tags": f'''<g transform="rotate(-16 44 34)"><path d="M14 20h40l16 14-16 14H14a4 4 0 0 1-4-4V24a4 4 0 0 1 4-4z" fill="{RED}" {S}/>
<circle cx="20" cy="34" r="4" fill="#fff" stroke="{N}" stroke-width="2.5"/><rect x="38" y="25" width="6" height="12" rx="2" fill="#fff"/><circle cx="41" cy="42" r="3.2" fill="#fff"/></g>
<g transform="translate(12 38)"><path d="M14 20h40l16 14-16 14H14a4 4 0 0 1-4-4V24a4 4 0 0 1 4-4z" fill="#24344d" {S}/>
<circle cx="20" cy="34" r="4" fill="#fff" stroke="{N}" stroke-width="2.5"/><polygon points="{star(33, 34, 7)}" fill="#fff"/><path d="M44 30h12M44 39h8" stroke="#fff" stroke-width="4"/></g>
<path d="M32 72c-8 10-2 20 12 18s30-6 42-16" fill="none" stroke="{N}" stroke-width="3.5"/>''',
    "chip": "".join(
        f'<line x1="{p}" y1="10" x2="{p}" y2="26" stroke="{N}" stroke-width="4.5"/><circle cx="{p}" cy="10" r="3.6" fill="{BLUE}" stroke="{N}" stroke-width="2.5"/>'
        f'<line x1="{p}" y1="74" x2="{p}" y2="90" stroke="{N}" stroke-width="4.5"/><circle cx="{p}" cy="90" r="3.6" fill="{BLUE}" stroke="{N}" stroke-width="2.5"/>'
        f'<line x1="10" y1="{p}" x2="26" y2="{p}" stroke="{N}" stroke-width="4.5"/><circle cx="10" cy="{p}" r="3.6" fill="{BLUE}" stroke="{N}" stroke-width="2.5"/>'
        f'<line x1="74" y1="{p}" x2="90" y2="{p}" stroke="{N}" stroke-width="4.5"/><circle cx="90" cy="{p}" r="3.6" fill="{BLUE}" stroke="{N}" stroke-width="2.5"/>'
        for p in (35, 45, 55, 65)) + f'''
<rect x="22" y="22" width="56" height="56" rx="8" fill="#1e3a6e" {S}/>
<rect x="31" y="31" width="38" height="38" rx="5" fill="#3d8bfd" stroke="#9cc6ff" stroke-width="2.5"/>
<text x="50" y="57" text-anchor="middle" font-family="Arimo,Arial,sans-serif" font-weight="700" font-size="17" fill="#fff">&lt;/&gt;</text>''',
    "db": f'''<path d="M8 22v46c0 5 8 9 18 9s18-4 18-9V22" fill="{BLUE}" {S}/><ellipse cx="26" cy="22" rx="18" ry="8" fill="#9cc6ff" {S}/>
<path d="M8 38c0 5 8 9 18 9s18-4 18-9M8 54c0 5 8 9 18 9s18-4 18-9" fill="none" stroke="{N}" stroke-width="3"/>
<path d="M46 30h28v16" fill="none" stroke="{N}" stroke-width="12"/><path d="M46 30h28v16" fill="none" stroke="{ORA}" stroke-width="6"/>
<path d="M63 44h22l-11 13z" fill="{ORA}" stroke="{N}" stroke-width="3.5"/>
''' + "".join(f'<path d="M54 {y}v8c0 4 9 7 20 7s20-3 20-7v-8" fill="{DBLUE}" stroke="{N}" stroke-width="3.5"/><ellipse cx="74" cy="{y}" rx="20" ry="7" fill="#6fa8ff" stroke="{N}" stroke-width="3.5"/>' for y in (82, 72, 62)),
    "globe": f'''<circle cx="56" cy="50" r="38" fill="#3b8fe8" {S}/>
<g fill="none" stroke="{N}" stroke-width="3.5"><ellipse cx="56" cy="50" rx="16" ry="38"/><path d="M56 12v76M20 36h72M20 64h72"/></g>
<rect x="4" y="38" width="70" height="25" rx="4" fill="{YEL}" {S}/>
<text x="39" y="57" text-anchor="middle" font-family="Arimo,Arial,sans-serif" font-weight="700" font-size="19" fill="{N}">www</text>''',
    "shield": f'''<path d="M50 6l36 12v28c0 24-16 38-36 48C30 84 14 70 14 46V18z" fill="{GRN}" {S}/>
<path d="M50 15l27 9v22c0 18-11 30-27 38z" fill="#5fd18e"/>
<path d="M50 6l36 12v28c0 24-16 38-36 48C30 84 14 70 14 46V18z" fill="none" {S}/>
<path d="M33 50l12 12 22-23" fill="none" stroke="{N}" stroke-width="12"/><path d="M33 50l12 12 22-23" fill="none" stroke="#fff" stroke-width="6"/>''',
    "reason": f'''<path d="{DOC}" fill="#fff" {S}/><path d="M52 6v14h14" fill="#dbe8f8" {S}/>
<text x="18" y="46" font-family="Georgia,serif" font-weight="700" font-size="40" fill="{BLUE}">“</text>
<path d="M38 32h18M18 54h30M18 64h20" stroke="{GREY}" stroke-width="4"/>
<line x1="76" y1="76" x2="92" y2="92" stroke="{N}" stroke-width="11"/><line x1="78" y1="78" x2="91" y2="91" stroke="{ORA}" stroke-width="5"/>
<circle cx="64" cy="64" r="18" fill="#fff1f1" stroke="{N}" stroke-width="6"/><path d="M57 57l14 14M71 57l-14 14" stroke="{RED}" stroke-width="5"/>''',
    "verdict": f'''<rect x="32" y="6" width="48" height="62" rx="3" fill="#fff" {S}/><rect x="23" y="15" width="48" height="62" rx="3" fill="#fff" {S}/>
<path d="M18 24h34l12 12v52a3 3 0 0 1-3 3H18a3 3 0 0 1-3-3V27a3 3 0 0 1 3-3z" fill="#fff" {S}/><path d="M52 24v12h12" fill="#dbe8f8" {S}/>
<path d="M22 46h30M22 56h30M22 66h18" stroke="{N}" stroke-width="3.5"/>
<circle cx="70" cy="76" r="16" fill="{GRN}" {S}/><path d="M62 76l6 6 10-11" fill="none" stroke="#fff" stroke-width="5"/>''',
    "chat": f'''<path d="M10 10h58a6 6 0 0 1 6 6v36a6 6 0 0 1-6 6H36l-15 13 2-13h-7a6 6 0 0 1-6-6V16a6 6 0 0 1 6-6z" fill="{BLUE}" {S}/>
<path d="M20 26h42M20 39h28" stroke="#fff" stroke-width="5"/>
<polygon points="{octagon(72, 72, 21)}" fill="{RED}" {S}/>
<text x="72" y="77" text-anchor="middle" font-family="Arimo,Arial,sans-serif" font-weight="700" font-size="13" fill="#fff">STOP</text>''',
    "monitor": f'''<rect x="6" y="10" width="88" height="60" rx="5" fill="#e8f2ff" {S}/>
<rect x="14" y="44" width="8" height="18" fill="{BLUE}" stroke="{N}" stroke-width="2.5"/><rect x="25" y="34" width="8" height="28" fill="{YEL}" stroke="{N}" stroke-width="2.5"/><rect x="36" y="24" width="8" height="38" fill="{GRN}" stroke="{N}" stroke-width="2.5"/>
<rect x="50" y="31" width="36" height="9" rx="2" fill="#ffe58a"/>
<path d="M52 24h32M52 36h28M52 48h32M52 58h20" stroke="{GREY}" stroke-width="4"/>
<path d="M42 70l-4 14h24l-4-14z" fill="{GREY}" {S}/><rect x="26" y="84" width="48" height="7" rx="3" fill="{N}"/>''',
    "robot": f'''<line x1="50" y1="6" x2="50" y2="17" stroke="{N}" stroke-width="5"/><circle cx="50" cy="7" r="5.5" fill="{RED}" stroke="{N}" stroke-width="3.5"/>
<rect x="5" y="34" width="11" height="24" rx="4" fill="{BLUE}" {S}/><rect x="84" y="34" width="11" height="24" rx="4" fill="{BLUE}" {S}/>
<rect x="40" y="70" width="20" height="10" fill="{GREY}" {S}/>
<rect x="21" y="78" width="58" height="18" rx="7" fill="{BLUE}" {S}/><circle cx="50" cy="87" r="4" fill="{YEL}" stroke="{N}" stroke-width="2.5"/>
<rect x="14" y="17" width="72" height="56" rx="16" fill="#fff" {S}/>
<rect x="24" y="29" width="52" height="31" rx="10" fill="#1e3a6e" stroke="{N}" stroke-width="4"/>
<circle cx="39" cy="43" r="5.5" fill="#5fd3ff"/><circle cx="61" cy="43" r="5.5" fill="#5fd3ff"/>
<path d="M42 51q8 6 16 0" fill="none" stroke="#5fd3ff" stroke-width="3.5"/>''',
    "trophy": f'''<path d="M28 18H15c0 15 7 21 15 23M72 18h13c0 15-7 21-15 23" fill="none" stroke="{N}" stroke-width="6"/>
<path d="M28 10h44v22c0 16-10 26-22 26S28 48 28 32z" fill="{YEL}" {S}/>
<rect x="44" y="58" width="12" height="13" fill="{OR2}" {S}/><rect x="28" y="71" width="44" height="16" rx="3" fill="#8b5a2b" {S}/>
<polygon points="{star(50, 32, 11)}" fill="{ORA}" stroke="{N}" stroke-width="2.5"/>''',
}


def icon(name, cx, cy, s):
    parts.append(f'<g transform="translate({cx - s / 2} {cy - s / 2}) scale({s / 100})" stroke-linejoin="round" stroke-linecap="round">{ICONS[name]}</g>')


def text(x, y, lines, size=21, bold=True, color=INK, anchor="middle"):
    spans = "".join(f'<tspan x="{x}" dy="{0 if i == 0 else size * 1.25}">{ln}</tspan>' for i, ln in enumerate(lines))
    parts.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" font-weight="{700 if bold else 400}" fill="{color}">{spans}</text>')


def node(name, cx, cy, s, title, desc, above=False, agent=False):
    icon(name, cx, cy, s)
    if agent:
        icon("robot", cx - s * 0.42, cy + s * 0.3, s * 0.5)
    if above:
        text(cx, cy - s / 2 - 16 - 22 * (len(title) - 1), title)
        text(cx, cy + s / 2 + 26, desc, 17, False, "#333")
    else:
        text(cx, cy + s / 2 + 28, title)
        text(cx, cy + s / 2 + 28 + 22 * len(title) + 4, desc, 17, False, "#333")


def arrow(pts, color=INK, both=False, sw=4):
    d = " ".join(f"{x},{y}" for x, y in pts)
    start = ' marker-start="url(#h)"' if both else ""
    parts.append(f'<polyline points="{d}" fill="none" stroke="{color}" stroke-width="{sw}" stroke-linejoin="round" marker-end="url(#h)"{start}/>')


def dashed(x, y, w, h, badge=None):
    parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="#fff" stroke="{INK}" stroke-width="2.5" stroke-dasharray="9 6"/>')
    if badge:
        bw = 15 + len(badge) * 10.5
        parts.append(f'<rect x="{x + w / 2 - bw / 2}" y="{y - 15}" width="{bw}" height="30" rx="3" fill="{INK}"/>')
        text(x + w / 2, y + 6, [badge], 16, color="#fff")


def group(x, y, w, h, title):
    parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="#fff" stroke="#1d2a3a" stroke-width="3"/>')
    tw = 30 + len(title) * 11.5
    parts.append(f'<rect x="{x + w / 2 - tw / 2}" y="{y - 19}" width="{tw}" height="38" rx="3" fill="{INK}"/>')
    text(x + w / 2, y + 8, [title], 21, color="#fff")


icon("evid", 130, 125, 150)
text(130, 232, ["Evidence <tspan font-style='italic'>e</tspan>"])
text(130, 258, ["screenshots, links,", "QR, voice notes"], 17, False, "#333")
icon("user", 130, 830, 150)
text(130, 937, ["User query <tspan font-style='italic'>q</tspan>"])
text(130, 963, ["“Is this a scam?”"], 17, False, "#333")

node("readers", 490, 125, 120, ["Evidence Readers"], ["turns screenshots, voice and QR", "into plain text"], above=True)
node("extract", 850, 125, 120, ["Fact Extractor (LLM)"], ["pulls item, price, deposit, seller", "and bank account out of the text"], above=True, agent=True)
node("facts", 1210, 125, 120, ["Facts <tspan font-style='italic'>f</tspan><tspan baseline-shift='sub' font-size='15'>i</tspan>"], ["each one cites its", "exact source quote"], above=True)
arrow([(212, 125), (418, 125)])
arrow([(562, 125), (778, 125)])
arrow([(922, 125), (1138, 125)])
arrow([(1282, 125), (1985, 125), (1985, 488), (1888, 488)])

node("lock", 490, 830, 120, ["Mask PII before every LLM call"], ["hides phone, bank account, card, OTP", "so no LLM ever sees them"], above=True)
node("judge", 850, 830, 120, ["Scam Judge (TypeSafe jev)"], ["estimates how likely each", "known scam type is"], above=True, agent=True)
node("tags", 1210, 830, 120, ["Risk Signals <tspan font-style='italic'>r</tspan>"], ["flags OTP requests, fake shippers,", "QR mismatch, reported accounts"], above=True)
arrow([(212, 830), (418, 830)])
arrow([(562, 830), (778, 830)])
arrow([(922, 830), (1138, 830)])
arrow([(1282, 830), (1985, 830), (1985, 556), (1888, 556)])

dashed(1290, 168, 660, 150, "TOOLS")
icon("db", 1350, 243, 92)
text(1497, 226, ["Tool Calls"])
text(1497, 252, ["check links, domains,", "places on live services"], 16, False, "#333")
arrow([(1608, 243), (1640, 243)], both=True)
icon("globe", 1700, 243, 100)
text(1855, 226, ["Open World <tspan font-style='italic'>K</tspan>"])
text(1855, 252, ["web pages, threat feeds,", "maps, bank blacklists"], 16, False, "#333")

group(920, 360, 1030, 330, "Agentic Investigation (LangGraph)")
arrow([(1862, 322), (1862, 462)], both=True)
node("robot", 1830, 522, 112, ["Investigator Agent"], ["calls tools (up to N rounds),", "then drafts a verdict"])
arrow([(1762, 522), (1517, 522)])
node("shield", 1450, 522, 112, ["Guardrail (code)"], ["drops reasons with no quote,", "then raises the floor:", "critical sign → High Risk"])
arrow([(1383, 522), (1137, 522)])
node("verdict", 1070, 522, 112, ["Verified verdict <tspan font-style='italic'>v</tspan>*"], ["risk level, score and", "the quotes behind it"])

arrow([(1015, 522), (780, 522), (780, 400), (646, 400)])
arrow([(780, 522), (780, 622), (646, 622)])
dashed(300, 328, 344, 145, "ANSWER")
icon("chat", 375, 404, 96)
text(530, 384, ["Chat answer +", "transfer gate"], 20)
text(530, 438, ["tells the user to STOP", "or inspect before paying"], 16, False, "#333")
dashed(300, 550, 344, 145, "UI")
icon("monitor", 375, 626, 96)
text(530, 600, ["Next.js UI"], 20)
text(530, 628, ["shows every step + quote;", "real PII appears only here"], 16, False, "#333")

dashed(25, 360, 215, 300, "EVAL")
icon("trophy", 132, 470, 120)
text(132, 576, ["Test AUC 0.997"], 20)
text(132, 602, ["(Codex 0.972)"], 17, False, "#333")

fonts = "".join(
    f'@font-face{{font-family:Arimo;font-weight:{wt};font-style:{st};src:url({b64((HERE / "fonts" / f"arimo-{wt}-{st}.woff2").read_bytes(), "font/woff2")}) format("woff2")}}'
    for wt in (400, 700) for st in ("normal", "italic"))
svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Arimo,Arial,sans-serif">'
       f'<defs><marker id="h" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="4.2" markerHeight="4.2" orient="auto-start-reverse">'
       f'<path d="M0,0 L10,5 L0,10 z" fill="{INK}"/></marker></defs><rect width="{W}" height="{H}" fill="#fff"/>{"".join(parts)}</svg>')
OUT.write_text(f'<!DOCTYPE html><html><head><meta charset="utf-8"><title>SafeGuard agent workflow</title><style>{fonts}'
               f'@page{{size:{W}px {H}px;margin:0}}html,body{{margin:0;padding:0}}svg{{display:block}}</style></head><body>{svg}</body></html>')
print("ok")
