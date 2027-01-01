# Builds the 200-message test set: 80 Hebrew messages written for the test + 120 real messages from two public collections.
# The real mail is not part of this project. Only its identifiers are, in large_real_ids.json. To repeat the test:
#   1. python -I evaluation/parse_mail.py <folder with the SpamAssassin archives> mail.json     (see realMail.js)
#   2. python -I evaluation/build_large.py mail.json large.json                                (downloads 60 files as text)
#   3. node evaluation/evaluate.js --large large.json
# Text only: no link is followed and no attachment is saved or opened.
import sys,os,re,json,email,hashlib,urllib.request
from concurrent.futures import ThreadPoolExecutor
here=os.path.dirname(os.path.abspath(__file__)); mail,out=sys.argv[1:3]
load=lambda f:json.load(open(f,encoding="utf-8"))
exec(open(os.path.join(here,"parse_mail.py"),encoding="utf-8").read().split("raw,out=sys.argv")[0])   # hdr, text, conv
def hdr(m,n):   # many of these mails carry raw UTF-8 in the headers
    v=next((str(v) for k,v in m.raw_items() if k.lower()==n.lower()),"").encode("utf-8","surrogateescape").decode("utf-8","replace")
    try: v=str(make_header(decode_header(v)))
    except Exception: pass
    return re.sub(r"\s+"," ",v).strip()
ids=load(os.path.join(here,"large_real_ids.json")); pot=ids["phishing_pot"]
def get(n):
    for attempt in range(4):
        try: b=urllib.request.urlopen(f"https://raw.githubusercontent.com/rf-peixoto/phishing_pot/{pot['commit']}/email/sample-{n}.eml",timeout=20).read(); break
        except OSError:
            if attempt==3: raise
    # the collection hides its own address as phishing@pot, which would give the answer away
    r=json.loads(re.sub(r"(?i)phishing(@|%40)pot",r"user\1example.com",json.dumps(conv(email.message_from_bytes(b),"phishing_pot"),ensure_ascii=False)))
    return {"id":f"RP{n}","label":"phishing","category":"real",**r}
with ThreadPoolExecutor(6) as ex: bad=list(ex.map(get,pot["samples"]))
want=set(ids["spamassassin"]["sha1_of_subject_newline_body"])
good={}
for r in load(mail):
    k=hashlib.sha1((r["subject"]+"\n"+r["bodySnippet"]).encode()).hexdigest()
    if k in want: good.setdefault(k,{"id":"RL"+k[:6],"category":"real",**r,"label":"legit"})
rows=bad+list(good.values())+load(os.path.join(here,"large_hebrew.json"))
assert len(bad)==60 and len(good)==60 and len({r["id"] for r in rows})==200,(len(bad),len(good),len(rows))
json.dump(rows,open(out,"w",encoding="utf-8"),ensure_ascii=False); print("messages:",len(rows))
