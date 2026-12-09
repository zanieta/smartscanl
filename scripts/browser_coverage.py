"""Observe explicit routes in a dedicated owner-controlled Playwright staging context."""
import re
from urllib.parse import urlsplit


def measure(context, origin, release, routes):
    """Use a fresh context with service_workers='block' and a read-only identity."""
    from playwright.sync_api import Error
    from time import monotonic

    site = urlsplit(origin)
    if (site.scheme != "https" or not site.hostname or site.username or site.password
            or origin != f"https://{site.netloc}" or context.pages
            or not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", release)):
        raise ValueError("Supply an HTTPS origin, release ID and unused staging context")
    if not 1 <= len(routes) <= 20 or any(
        not re.fullmatch(r"/(?:[A-Za-z0-9_/-]*)", path) or "//" in path
        or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,63}", marker)
        for path, marker in routes.items()
    ):
        raise ValueError("Supply 1–20 explicit paths and stable test marker IDs")
    counts = dict(rendered=0, login_required=0, unverified=0)
    active = [""]

    def scoped(route):
        req = route.request
        url = urlsplit(req.url)
        allowed = (req.method == "GET" and not req.redirected_from
                   and (url.scheme, url.netloc) == (site.scheme, site.netloc)
                   and (not req.is_navigation_request() or req.url == origin + active[0]))
        if not allowed:
            return route.abort()
        try:
            response = route.fetch(max_redirects=0, timeout=4000)
            try:
                if 300 <= response.status < 400:
                    return route.fulfill(status=409, body="Redirect not followed")
                route.fulfill(response=response)
            finally:
                response.dispose()
        except Error:
            route.abort()

    context.route("**/*", scoped)
    context.route_web_socket("**/*", lambda ws: ws.close())
    deadline = monotonic() + 60
    try:
        for path, marker in routes.items():
            if monotonic() >= deadline:
                counts["unverified"] += 1
                continue
            active[0] = path
            page = context.new_page()
            outcome = "unverified"
            try:
                response = page.goto(origin + path, wait_until="domcontentloaded", timeout=4000)
                if response and response.status in (401, 403):
                    outcome = "login_required" if response.status == 401 else "unverified"
                elif response and response.ok and page.url == origin + path:
                    page.get_by_test_id(marker).wait_for(state="visible", timeout=1500)
                    if page.url == origin + path:
                        outcome = "rendered"
            except Error:
                pass
            finally:
                page.close()
            counts[outcome] += 1
    finally:
        context.close()
    return dict(format="security360-browser-1", origin=origin, release=release, **counts)
