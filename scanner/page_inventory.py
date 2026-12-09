"""Bounded inventory of explicitly approved public pages; never execute page content."""
import re
from urllib.parse import parse_qsl

import httpx

MAX_PAGES = 3
PATH = re.compile(r"(?:/[a-z][a-z0-9_-]{0,31}){1,4}/?\Z")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,47}\Z")
API_LABELS = {"contact", "search", "status", "products", "items", "news", "v1", "v2"}


def approved_paths(paths):
    if len(paths) > MAX_PAGES or any(not isinstance(p,str) or len(p)>96 or not PATH.fullmatch(p)
        or api_label(p) for p in paths):
        raise ValueError("Approve at most three simple public page paths, such as /about. No API paths, query strings or fragments.")
    return tuple(dict.fromkeys(paths))


def api_label(path):
    pieces = path.strip("/").split("/")
    if pieces[0] == "graphql":
        return "/graphql" if len(pieces)==1 else "/graphql/…"
    if pieces[0] != "api":
        return None
    return "/" + "/".join(["api", *(s if s in API_LABELS else "…" for s in pieces[1:4])])


def references(soup, page, approved):
    linked, apis, names = set(), set(), set()
    outside = unapproved = 0
    def name(value):
        if isinstance(value,str) and len(names)<32 and NAME.fullmatch(value):
            names.add(value)
    for field in soup.select("form [name]")[:256]:
        name(field.get("name"))
    base = soup.find("base", href=True)
    for element in soup.select("a[href], form[action], [data-api]")[:256]:
        for attr in ("href","action","data-api"):
            ref = element.get(attr)
            if not isinstance(ref,str) or not ref or len(ref)>2048:
                continue
            try:
                target=(page.join(base["href"]) if base else page).join(ref)
                if target.userinfo or (target.scheme,target.host,target.port)!=(page.scheme,page.host,page.port):
                    outside+=1
                    continue
                for key,_ in parse_qsl(target.query.decode("ascii"),keep_blank_values=True,max_num_fields=64):
                    name(key)
                path=target.raw_path.partition(b"?")[0].decode("ascii")
                api=api_label(path)
                if api and len(apis)<16:
                    apis.add(api)
                elif attr=="href" and element.name=="a" and not target.query and path in approved:
                    linked.add(path)
                elif attr=="href" and element.name=="a":
                    unapproved+=1
            except (httpx.InvalidURL,UnicodeError,ValueError):
                continue
    return dict(linked=sorted(linked),apis=sorted(apis),parameters=sorted(names),outside=outside,unapproved=unapproved)
