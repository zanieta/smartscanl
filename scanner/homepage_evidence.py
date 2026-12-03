"""Inventory external references; never fetch assets, store markup, or submit forms."""
import re
from urllib.parse import urlsplit
from bs4 import BeautifulSoup

LIMIT = 256 * 1024
VERSION = r"\d{1,3}\.\d{1,3}(?:\.\d{1,3})?(?:[-.]?(?:alpha|beta|rc)(?:[.-]?\d+)?)?"
FILE = re.compile(rf"(jquery|bootstrap)(?:\.bundle|\.slim)?(?:[-.]v?({VERSION}))?(?:\.min)?\.(?:js|css)$", re.I)

def inventory(body,partial):
    soup=BeautifulSoup(body.decode("utf-8","replace"),"html.parser")
    assets={}
    for el in soup.select("script[src],link[rel~=stylesheet][href]"):
        try: parts=urlsplit(el.get("src") or el.get("href") or "").path.lower().split("/")
        except ValueError: continue
        match=FILE.fullmatch(parts[-1])
        if not match or len(assets)>=48: continue
        name,version=match.groups()
        if not version:
            directory=re.search(rf"(?:^|/){name}[/@-]({VERSION})(?:/|$)", "/".join(parts[:-1]))
            version=directory[1] if directory else None
        assets[(name,version,parts[-1])] = dict(name=name,version=version,file=parts[-1])
    forms=soup.find_all("form")
    methods={"get":0,"post":0,"other":0}
    for form in forms:
        method=str(form.get("method","get")).strip().lower()
        methods[method if method in ("get","post") else "other"]+=1
    return dict(status="partial" if partial else "inspected",assets=list(assets.values()),methods=methods,
                forms=len(forms),hidden=len(soup.select('input[type="hidden" i]')),
                captcha=bool(soup.select_one(".g-recaptcha,.h-captcha,.cf-turnstile")))
