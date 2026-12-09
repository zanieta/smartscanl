"""Inventory external references; never fetch assets, store markup, or submit forms."""
import re
from urllib.parse import urlsplit
from bs4 import BeautifulSoup
from scanner.bootstrap_fingerprints import declared_version

LIMIT = 256 * 1024
VERSION = r"\d{1,3}\.\d{1,3}(?:\.\d{1,3})?(?:[-.]?(?:alpha|beta|rc)(?:[.-]?\d+)?)?"
FILE = re.compile(rf"(jquery|bootstrap)(?:\.bundle|\.slim)?(?:[-.]v?({VERSION}))?(?:\.min)?\.(?:js|css)$", re.I)

def inventory(body,partial,page=None,approved=()):
    soup=BeautifulSoup(body.decode("utf-8","replace"),"html.parser")
    assets={}
    for el in soup.select("script[src],link[rel~=stylesheet][href]"):
        try: parts=urlsplit(el.get("src") or el.get("href") or "").path.lower().split("/")
        except ValueError: continue
        match=FILE.fullmatch(parts[-1])
        if not match or len(assets)>=48: continue
        name,version=match.groups()
        source="filename" if version else "unversioned reference"
        if not version:
            directory=re.search(rf"(?:^|/){name}[/@-]({VERSION})(?:/|$)", "/".join(parts[:-1]))
            version=directory[1] if directory else None
            if version:
                source="asset path"
        declared=declared_version(el.get("integrity"),parts[-1]) if name=="bootstrap" else None
        if declared:
            if version and version!=declared:
                version,source=None,"conflicting asset path and integrity declaration"
            else:
                version,source=declared,"publisher fingerprint declared in markup; bytes not checked"
        assets[(name,version,parts[-1],source)] = dict(name=name,version=version,file=parts[-1],source=source)
    generators={}
    for meta in soup.select('meta[name="generator" i]')[:16]:
        match=re.fullmatch(rf"(WordPress|Drupal|Joomla!?|Hugo)(?:\s+v?({VERSION}))?",
                           str(meta.get("content","")).strip(), re.I)
        if match:
            generators[match[0].lower()]={"name":match[1],"version":match[2]}
    forms=soup.find_all("form")
    methods={"get":0,"post":0,"other":0}
    for form in forms:
        method=str(form.get("method","get")).strip().lower()
        methods[method if method in ("get","post") else "other"]+=1
    from scanner.page_inventory import references
    refs = references(soup,page,approved) if page is not None else {}
    return dict(status="partial" if partial else "inspected",assets=list(assets.values()),methods=methods,**refs,
                generators=list(generators.values()),password_controls=len(soup.select('input[type="password" i]')),
                upload_controls=len(soup.select('input[type="file" i]')),
                forms=len(forms),hidden=len(soup.select('input[type="hidden" i]')),
                captcha=bool(soup.select_one(".g-recaptcha,.h-captcha,.cf-turnstile")))
