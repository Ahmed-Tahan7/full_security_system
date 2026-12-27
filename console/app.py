"""The console server: serves the page and is the only thing the page talks to.

  page -> /api/grc/...   GRC's API
  page -> /api/blue/...  the Blue API (blue-team/blueteam/api.py)
  page -> /api/red/...   the Red agent, in this process (red.py)

Who may do what: you sign in with your name and either CONSOLE_PASSWORD, which gives all
four roles at once, or one service token, which gives only its own role. Everyone signed in
can read everything; an action is sent with the token of the role it needs, and only if you
hold that role. GRC and Blue still check the token themselves.
"""
from __future__ import annotations

import asyncio
import hmac
import mimetypes
import os
import re
import secrets
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

ROOT = Path(__file__).resolve().parents[1]
STATIC = Path(__file__).with_name("static")
ROLES = ("grc", "red", "blue", "ciso")
SESSION_SECONDS = 8 * 3600
SAFE_PATH = re.compile(r"[A-Za-z0-9_.:/ -]+")
mimetypes.add_type("text/javascript", ".js")  # Windows may map .js to text/plain, which browsers refuse


def load_env() -> None:
    """Root .env first (the single source of the tokens), then red-team/.env for lab settings."""
    for path in (ROOT / ".env", ROOT / "red-team" / ".env"):
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split(" #", 1)[0].strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())
    if os.getenv("GRC_TOKEN_RED"):
        os.environ["GRC_RED_TOKEN"] = os.environ["GRC_TOKEN_RED"]


def make_red():
    """The Red agent, or the reason it can't run here. The rest of the console works without it."""
    sys.path.insert(0, str(ROOT / "red-team"))
    try:
        from .red import RedRuns
    except ImportError as exc:
        return None, f"The Red agent is not installed ({exc}). Run: pip install -r red-team/requirements.txt"
    return RedRuns(Path(os.getenv("RED_RUNS_DIR") or ROOT / "red-team" / "runs")), ""


class Login(BaseModel):
    name: str = Field(pattern=r"\S", max_length=80)
    token: str = Field(min_length=1, max_length=500)


class RunRequest(BaseModel):
    run_id: str
    checks: list[str] = []
    targets: str = ""
    use_llm: bool = False
    post: bool = True
    auto: bool = False  # autonomous: approve the whole plan with no person
    max_steps: int = Field(default=10, ge=1, le=50)
    max_seconds: float = Field(default=600, ge=10, le=3600)


class ScopeHost(BaseModel):
    host: str = Field(min_length=1, max_length=255)  # a URL or bare host the operator typed


class Approval(BaseModel):
    action_ids: list[str] = []


class Retest(BaseModel):
    finding_ids: list[str] = []


def create_app(*, grc_transport=None, blue_transport=None, red=None) -> FastAPI:
    load_env()
    tokens = {r: os.getenv(f"GRC_TOKEN_{r.upper()}", "") for r in ROLES}
    password = os.getenv("CONSOLE_PASSWORD", "").strip()  # empty turns this way in off
    grc_url = os.getenv("GRC_BASE_URL", "http://127.0.0.1:8000")
    blue_url = os.getenv("BLUE_API_URL", "http://127.0.0.1:8502")
    ollama_url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
    red, red_problem = (red, "") if red is not None else make_red()
    sessions: dict[str, dict] = {}

    grc = httpx.AsyncClient(base_url=grc_url, timeout=60, transport=grc_transport)
    blue = httpx.AsyncClient(base_url=blue_url, timeout=180, transport=blue_transport)
    probe = httpx.AsyncClient(timeout=2)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        for client in (grc, blue, probe):
            await client.aclose()

    app = FastAPI(title="Purple-team console", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    # Refuses other host names, so a web page can't reach this server through DNS rebinding.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------ sessions
    # The session key travels in a header, not a cookie: cookies are shared between ports,
    # so the vulnerable lab apps on 127.0.0.1 would receive it.

    def signed_in(request: Request) -> dict:
        key = request.headers.get("X-Console-Session", "")
        session = sessions.get(key)
        if session is None or session["until"] < time.time():
            sessions.pop(key, None)
            raise HTTPException(401, "Sign in first")
        return session

    def needs(role: str):
        def check(session: dict = Depends(signed_in)) -> dict:
            if role not in session["roles"]:
                raise HTTPException(403, f"This needs the {role} token")
            return session
        return check

    def me(session: dict) -> dict:
        return {"name": session["name"], "roles": sorted(session["roles"])}

    @app.post("/api/login")
    async def login(body: Login, request: Request):
        """Signs in, or adds a role to the current session."""
        if not any(tokens.values()):
            raise HTTPException(503, "No tokens found. Copy .env.example to .env, set the four tokens and restart.")
        def given(secret: str) -> bool:
            return bool(secret) and hmac.compare_digest(secret.encode(), body.token.strip().encode())
        if given(password):
            role, held = "all", {r for r in ROLES if tokens[r]}
        else:
            role = next((r for r in ROLES if given(tokens[r])), None)
            held = {role}
        if role is None:
            await asyncio.sleep(0.5)
            raise HTTPException(403, "That is not the console password or one of the four tokens in .env")
        key = request.headers.get("X-Console-Session", "")
        session = sessions.get(key)
        if session is None or session["until"] < time.time():
            key = secrets.token_urlsafe(32)
            session = sessions[key] = {"roles": set(), "until": time.time() + SESSION_SECONDS}
        session["name"] = body.name.strip()
        session["roles"] |= held
        return {"session": key, **me(session), "role": role}

    @app.post("/api/logout")
    def logout(request: Request):
        sessions.pop(request.headers.get("X-Console-Session", ""), None)
        return {"ok": True}

    @app.get("/api/me")
    def who(session: dict = Depends(signed_in)):
        return me(session)

    # ------------------------------------------------------------ health

    async def alive(client: httpx.AsyncClient, url: str) -> bool:
        try:
            return (await client.get(url, timeout=2)).status_code < 500
        except httpx.HTTPError:
            return False

    @app.get("/api/status")
    async def status(_: dict = Depends(signed_in)):
        targets = [t.split("=", 1) for t in os.getenv("RED_TARGET_URLS", "").split(",") if "=" in t]
        grc_ok, blue_ok, llm_ok, *lab = await asyncio.gather(
            alive(grc, "/health"), alive(blue, "/health"), alive(probe, f"{ollama_url}/api/tags"),
            *(alive(probe, url.strip()) for _, url in targets))
        return {"parts": [
            {"name": "GRC", "team": "grc", "ok": grc_ok, "where": grc_url, "hint": "docker compose up -d grc"},
            {"name": "Blue", "team": "blue", "ok": blue_ok, "where": blue_url, "hint": "docker compose up -d --build blue"},
            {"name": "Red agent", "team": "red", "ok": red is not None, "where": "in the console", "hint": red_problem},
            *({"name": f"Target {a.strip()}", "team": "red", "ok": ok, "where": u.strip(),
               "hint": "docker compose up -d web-sensor"} for (a, u), ok in zip(targets, lab)),
            {"name": "Local AI model", "team": "grc", "ok": llm_ok, "where": ollama_url, "optional": True,
             "hint": "docker compose --profile llm up -d ollama"},
        ]}

    # ------------------------------------------------------------ GRC and Blue

    async def forward(client, name: str, request: Request, path: str, token: str, seconds: float) -> Response:
        if ".." in path or not SAFE_PATH.fullmatch(path):
            raise HTTPException(400, "Bad path")
        headers = {"Authorization": f"Bearer {token}"}
        if "content-type" in request.headers:
            headers["Content-Type"] = request.headers["content-type"]
        try:
            reply = await client.request(request.method, path, params=request.query_params,
                                         content=await request.body(), headers=headers, timeout=seconds)
        except httpx.TimeoutException:
            raise HTTPException(504, f"{name} took too long to answer")
        except httpx.HTTPError:
            raise HTTPException(502, f"{name} is not reachable at {client.base_url}")
        if reply.status_code == 401:  # not the operator's sign-in: this server's token is wrong there
            raise HTTPException(502, f"{name} refused the console's token. It was started with different tokens than .env.")
        return Response(reply.content, reply.status_code, media_type=reply.headers.get("content-type"))

    @app.get("/api/grc/{path:path}")
    async def grc_read(path: str, request: Request, _: dict = Depends(signed_in)):
        return await forward(grc, "GRC", request, f"/api/v1/{path}", tokens["grc"], 60)

    @app.api_route("/api/grc/{path:path}", methods=["POST", "PUT"])
    async def grc_write(path: str, request: Request, session: dict = Depends(signed_in)):
        role = request.headers.get("X-Role", "grc")
        if role not in ("grc", "ciso"):
            raise HTTPException(400, "GRC actions are done as grc or ciso")
        if role not in session["roles"]:
            raise HTTPException(403, f"This needs the {role} token")
        # Long, because the local model may compare many clauses one after the other.
        return await forward(grc, "GRC", request, f"/api/v1/{path}", tokens[role], 900)

    @app.get("/api/blue/{path:path}")
    async def blue_read(path: str, request: Request, _: dict = Depends(signed_in)):
        return await forward(blue, "Blue", request, f"/{path}", tokens["blue"], 180)

    @app.post("/api/blue/{path:path}")
    async def blue_write(path: str, request: Request, _: dict = Depends(needs("blue"))):
        return await forward(blue, "Blue", request, f"/{path}", tokens["blue"], 180)

    # ------------------------------------------------------------ Red

    def red_side():
        if red is None:
            raise HTTPException(503, red_problem)
        return red

    def attempt(work, *args):
        try:
            result = work(*args)
        except Exception as exc:
            if type(exc).__name__ != "RedError":
                raise
            raise HTTPException(409, str(exc))
        return {"ok": True} if result is None else result

    @app.get("/api/red/options")
    async def red_options(_: dict = Depends(signed_in), side=Depends(red_side)):
        used = set()  # a run ID that GRC already knows would mix two exercises
        for kind in ("findings", "incidents"):
            try:
                reply = await grc.get(f"/api/v1/{kind}", headers={"Authorization": f"Bearer {tokens['grc']}"}, timeout=5)
                used |= {row["exercise_run_id"] for row in reply.raise_for_status().json()}
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                pass  # GRC is off: Red's own folder still counts
        return side.options(used)

    @app.get("/api/red/scope")
    def red_scope(_: dict = Depends(signed_in), side=Depends(red_side)):
        return side.scope()

    @app.post("/api/red/scope")
    def red_authorize(body: ScopeHost, _: dict = Depends(needs("red")), side=Depends(red_side)):
        # The page only calls this after the operator confirmed they are authorized to test the host.
        return attempt(side.authorize, body.host)

    @app.post("/api/red/scope/remove")
    def red_deauthorize(body: ScopeHost, _: dict = Depends(needs("red")), side=Depends(red_side)):
        return attempt(side.deauthorize, body.host)

    @app.get("/api/red/job")
    def red_job(_: dict = Depends(signed_in), side=Depends(red_side)):
        return {"job": side.job()}

    @app.get("/api/red/runs")
    def red_runs(_: dict = Depends(signed_in), side=Depends(red_side)):
        return side.saved()

    @app.get("/api/red/runs/{run_id}")
    def red_run(run_id: str, _: dict = Depends(signed_in), side=Depends(red_side)):
        return attempt(side.detail, run_id)

    @app.get("/api/red/runs/{run_id}/report/{kind}")
    def red_report(run_id: str, kind: str, _: dict = Depends(signed_in), side=Depends(red_side)):
        return PlainTextResponse(attempt(side.report, run_id, kind))

    @app.post("/api/red/runs")
    def red_start(body: RunRequest, _: dict = Depends(needs("red")), side=Depends(red_side)):
        return attempt(side.start, body.run_id, body.checks, body.targets, body.use_llm, body.post,
                       body.max_steps, body.max_seconds, body.auto)

    @app.post("/api/red/job/approve")
    def red_approve(body: Approval, session: dict = Depends(needs("red")), side=Depends(red_side)):
        return attempt(side.approve, session["name"], body.action_ids)

    @app.post("/api/red/job/reject")
    def red_reject(session: dict = Depends(needs("red")), side=Depends(red_side)):
        return attempt(side.reject, session["name"])

    @app.post("/api/red/job/stop")
    def red_stop(_: dict = Depends(needs("red")), side=Depends(red_side)):
        return attempt(side.stop)

    @app.post("/api/red/runs/{run_id}/retest")
    def red_retest(run_id: str, body: Retest, _: dict = Depends(needs("red")), side=Depends(red_side)):
        return attempt(side.retest, run_id, body.finding_ids)

    # ------------------------------------------------------------ the page

    @app.exception_handler(Exception)
    async def unexpected(_: Request, exc: Exception):
        return JSONResponse({"detail": f"The console failed: {type(exc).__name__}"}, 500)

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
