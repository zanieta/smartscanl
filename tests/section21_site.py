"""Disposable application for in-process acceptance only; not a deployment entrypoint."""
from html import escape
from secrets import token_urlsafe

from fastapi import Cookie, Depends, FastAPI, File, Header, HTTPException, Response, UploadFile
from fastapi.responses import HTMLResponse
from sqlalchemy import text


def create_site(storage, database, *, upload_limit=64):
    if not 0 <= upload_limit <= 64:
        raise ValueError("Fixture upload limit must be between zero and 64 bytes")
    app = FastAPI()
    tickets = {name: token_urlsafe(32) for name in ("alice", "bob")}
    sessions = {}
    outbound = []

    def identity(sid: str = Cookie("")):
        if sid not in sessions:
            raise HTTPException(401)
        return sessions[sid]

    def write(user=Depends(identity), x_csrf: str = Header("")):
        if x_csrf != user[1]:
            raise HTTPException(403)
        return user

    @app.get("/", response_class=HTMLResponse)
    def home():
        return '<a href="/about">About</a><form method="post" action="/upload"><input type="file" name="asset"></form>'

    @app.get("/about", response_class=HTMLResponse)
    def about():
        return '<a href="/team">Team</a>'

    @app.get("/team", response_class=HTMLResponse)
    def team():
        return '<a href="/api/records">Records</a>'

    @app.post("/login")
    def login(response: Response, ticket: str = Header("")):
        owner = next((name for name, value in tickets.items() if value == ticket), None)
        if not owner:
            raise HTTPException(401)
        sid, csrf = token_urlsafe(32), token_urlsafe(32)
        sessions[sid] = owner, csrf
        response.set_cookie("sid", sid, httponly=True, secure=True, samesite="strict")
        return {"csrf": csrf}

    @app.post("/logout")
    def logout(response: Response, sid: str = Cookie(""), user=Depends(write)):
        sessions.pop(sid)
        response.delete_cookie("sid")
        return {"signed_out": True}

    @app.get("/api/records/{owner}")
    def record(owner: str, user=Depends(identity)):
        if user[0] != owner:
            raise HTTPException(404)
        with database() as db:
            return {"owner": db.scalar(text("SELECT CAST(:owner AS text)"), {"owner":owner})}

    @app.get("/preview", response_class=HTMLResponse)
    def preview(label: str):
        return "<p>" + escape(label) + "</p>"

    @app.post("/dispatch")
    def dispatch(destination: str, user=Depends(write)):
        if destination != "internal-catalog":
            raise HTTPException(403)
        outbound.append(destination)  # In-memory transport; never connects.
        return {"queued":True}

    @app.post("/upload", status_code=201)
    async def upload(asset: UploadFile = File(...), user=Depends(write)):
        if asset.content_type != "text/plain" or not (asset.filename or "").endswith(".txt"):
            raise HTTPException(415)
        data = await asset.read(upload_limit+1)
        if len(data) > upload_limit:
            raise HTTPException(413)
        if not data.isascii() or not data:
            raise HTTPException(415)
        name = token_urlsafe(12)
        (storage / name).write_bytes(data)
        return {"id":name}

    @app.post("/graphql")
    def graphql_endpoint(body: dict, user=Depends(identity)):
        from graphql import build_schema, graphql_sync, GraphQLError
        schema = build_schema("type Query { publicLabel: String!, privateLabel(owner: String!): String }")
        def private(info, owner):
            if owner != user[0]:
                raise GraphQLError("Not permitted")
            return owner
        result = graphql_sync(schema, body["query"], root_value={"publicLabel":"sample","privateLabel":private},
                              variable_values=body.get("variables"))
        return result.formatted

    return app, tickets, outbound
