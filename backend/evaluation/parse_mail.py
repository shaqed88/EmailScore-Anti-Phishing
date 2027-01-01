# mbox / tar -> json lines with the same fields the add-on sends. Text only: nothing is opened, saved or executed.
import sys,re,json,mailbox,tarfile,email,email.policy,html,hashlib
from email.header import decode_header,make_header
def hdr(m,n):
    try: return re.sub(r"\s+"," ",str(make_header(decode_header(str(m.get(n) or ""))))).strip()
    except Exception: return re.sub(r"\s+"," ",str(m.get(n) or "")).strip()
def text(p):
    b=p.get_payload(decode=True) or b""
    for c in (p.get_content_charset() or "utf-8","utf-8","latin-1"):
        try: return b.decode(c)
        except Exception: pass
    return ""
def conv(m,src):
    plain=htm="";atts=[]
    for p in m.walk():
        if p.is_multipart(): continue
        fn=p.get_filename(); ct=p.get_content_type()
        if fn and not (ct.startswith("image/") and p.get("Content-ID")): atts.append({"filename":str(fn)[:120],"isZip":str(fn).lower().endswith(".zip")})
        elif ct=="text/plain" and not plain: plain=text(p)
        elif ct=="text/html" and not htm: htm=text(p)
    clean=html.unescape(re.sub(r"<[^>]+>"," ",re.sub(r"(?is)<(style|script)\b.*?</\1>"," ",htm)))
    body=re.sub(r"\s+"," ",plain if plain.strip() else clean).strip()[:2000]
    urls=re.findall(r"""https?://[^\s"'<>)]+""",plain)+[html.unescape(u) for u in re.findall(r"""(?i)href\s*=\s*["']?(https?://[^\s"'>]+)""",htm)]
    return {"src":src,"subject":hdr(m,"Subject")[:300],"from":hdr(m,"From")[:200],"replyTo":hdr(m,"Reply-To")[:200],"bodySnippet":body,"urls":list(dict.fromkeys(urls))[:50],"attachments":atts,"hasZip":any(a["isZip"] for a in atts)}
raw,out=sys.argv[1:3]; rows=[]
for f in ("easy_ham","easy_ham_2","hard_ham"):
    with tarfile.open(f"{raw}/20030228_{f}.tar.bz2") as t:
        for i in t:
            if i.isfile() and re.match(r"\d",i.name.split("/")[-1]): rows.append({**conv(email.message_from_bytes(t.extractfile(i).read()),f"sa-{f}"),"label":"legit"})
seen=set();keep=[]
from collections import Counter
total=Counter(r["src"] for r in rows)
for r in rows:
    if "mailer-daemon" in r["from"].lower() or "DON'T DELETE THIS MESSAGE" in r["subject"] or len(r["bodySnippet"])<20: continue
    k=hashlib.sha1(re.sub(r"[\W\d_]+","",(r["bodySnippet"][:400]).lower()).encode()).hexdigest()
    if k in seen: continue
    seen.add(k); keep.append(r)
json.dump(keep,open(out,"w",encoding="utf-8"),ensure_ascii=False)
print("raw",dict(total)); print("kept",dict(Counter(r["src"] for r in keep)))
heb=sum(bool(re.search("[א-ת]",r["bodySnippet"])) for r in keep); asc=Counter((r["src"],bool(re.search(r"[^\x00-\x7f]{8,}",r["bodySnippet"]))) for r in keep); print("hebrew",heb,"nonlatin",dict(asc))
