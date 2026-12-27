"""HTTP access to the Blue Team store, used by the central console (console/).

    python -m uvicorn blueteam.api:app --port 8502

It offers what dashboard.py offers, with the same store and the same policy.
Every call except /health needs the blue GRC token (GRC_TOKEN) as a bearer token.
"""
import csv
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from .active_directory import ResponseError
from .explainer import llm_summary, plain_explanation
from .integration import contract_id, grc_report, is_sample, load_runs, seconds_between, send_all
from .models import ROOT, load_config
from .opnsense import blocked
from .responder import NEEDS_APPROVAL, NEEDS_PASSWORD, is_live
from .store import Store


def config():
    return load_config()


def require_blue(request: Request, cfg=Depends(config)):
    token = cfg["integration"]["grc_token"]
    if not token:
        raise HTTPException(503, "The Blue API is locked: start it with GRC_TOKEN set to the blue token.")
    if not hmac.compare_digest(request.headers.get("Authorization", "").encode(), f"Bearer {token}".encode()):
        raise HTTPException(401, "Needs the blue token")


def open_store(cfg=Depends(config)):
    return Store(ROOT / cfg["paths"]["database"])


app = FastAPI(title="Blue Team API")
LOCKED = [Depends(require_blue)]


class Decision(BaseModel):
    approve: bool
    person: str = Field(pattern=r"\S")
    password: str = ""


class Undo(BaseModel):
    person: str = Field(pattern=r"\S")
    password: str = ""


@app.get("/health")
def health():
    return {"status": "ok"}


def baseline_windows(cfg):
    path = ROOT / cfg["paths"]["baseline"]
    if not path.exists():
        return 0
    with path.open(encoding="utf-8", newline="") as file:
        return max(0, sum(1 for _ in csv.reader(file)) - 1)


def web_sensor(cfg):
    """Is web traffic being recorded, and when was the last request?"""
    path = cfg["web"]["log_file"]
    if not path:
        return {"on": False, "last_request": None}
    file = Path(path)
    seen = file.exists() and file.stat().st_size > 0
    return {"on": True, "last_request": datetime.fromtimestamp(file.stat().st_mtime, timezone.utc).isoformat() if seen else None}


def action_view(action, cfg):
    kind, status = action["kind"], action["status"]
    return {**action, "live": is_live(kind, cfg),
            "needs_password": kind in NEEDS_PASSWORD and is_live(kind, cfg),
            "can_decide": status == "pending" or (status == "failed" and NEEDS_APPROVAL[kind]),
            "can_undo": status == "done"}


@app.get("/state", dependencies=LOCKED)
def state(cfg=Depends(config), store=Depends(open_store)):
    """Everything the console shows, in one answer."""
    sent = {row["incident_id"]: row["time"] for row in store.rows("SELECT incident_id, time FROM sent")}
    incidents = []
    for item in store.incidents():
        actions = store.actions(item["incident_id"])
        real = [a for a in actions if a["status"] in ("done", "undone") and a["finished_at"]]
        first = min(real, key=lambda a: a["finished_at"], default=None)
        grc_id = contract_id(item["incident_id"])
        incidents.append({
            **item, "explanation": plain_explanation(item), "actions": [action_view(a, cfg) for a in actions],
            "seconds_to_detect": seconds_between(item["start"], item["detected_at"]),
            "seconds_to_contain": seconds_between(item["detected_at"], first["finished_at"]) if first else None,
            "grc_incident_id": grc_id, "sent_at": sent.get(grc_id)})
    evaluation = ROOT / "data/out/evaluation.json"
    windows = baseline_windows(cfg)
    return {
        "incidents": incidents,
        "audit": store.rows("SELECT time, actor, what FROM audit ORDER BY id DESC LIMIT 200"),
        "evaluation": json.loads(evaluation.read_text(encoding="utf-8")) if evaluation.exists() else None,
        "web_sensor": web_sensor(cfg),
        "live_actions": cfg["response"]["live_actions"],
        "response_account": cfg["response"]["active_directory"]["user"],
        "model": {"windows": windows, "ready": windows >= cfg["anomaly"]["min_training_windows"]},
        "grc_connected": bool(cfg["integration"]["grc_url"]),
        "exercise_run_id": cfg["integration"]["exercise_run_id"],
    }


@app.get("/firewall", dependencies=LOCKED)
def firewall(cfg=Depends(config)):
    """What the firewall itself says, not what our database believes."""
    if not is_live("block_ip", cfg):
        return {"state": "simulated", "blocked": []}
    try:
        return {"state": "live", "blocked": sorted(blocked(cfg["response"]["opnsense"]))}
    except ResponseError as error:
        return {"state": "no_answer", "blocked": [], "note": str(error)}


def find_action(store, action_id):
    rows = store.rows("SELECT * FROM actions WHERE action_id=?", (action_id,))
    if not rows:
        raise HTTPException(404, "No such action")
    return rows[0]


def need_password(action, password, cfg):
    if action["kind"] in NEEDS_PASSWORD and is_live(action["kind"], cfg) and not password:
        raise HTTPException(400, f"This is a real action. It needs the password of "
                                 f"{cfg['response']['active_directory']['user']}.")


@app.post("/actions/{action_id}/decide", dependencies=LOCKED)
def decide(action_id: str, body: Decision, cfg=Depends(config), store=Depends(open_store)):
    action = find_action(store, action_id)
    if not action_view(action, cfg)["can_decide"]:
        raise HTTPException(409, "Someone already decided on this action")
    if body.approve:
        need_password(action, body.password, cfg)
    if not store.decide(action_id, body.approve, body.person, cfg, body.password):
        raise HTTPException(409, "Someone already decided on this action")
    return action_view(find_action(store, action_id), cfg)


@app.post("/actions/{action_id}/undo", dependencies=LOCKED)
def undo(action_id: str, body: Undo, cfg=Depends(config), store=Depends(open_store)):
    action = find_action(store, action_id)
    if action["status"] != "done":
        raise HTTPException(409, "Only a finished real action can be undone")
    need_password(action, body.password, cfg)
    try:
        store.undo(action_id, body.person, cfg, body.password)
    except ResponseError as error:
        raise HTTPException(502, str(error))
    return action_view(find_action(store, action_id), cfg)


@app.post("/incidents/{incident_id}/summary", dependencies=LOCKED)
def summary(incident_id: str, cfg=Depends(config), store=Depends(open_store)):
    incident = next((i for i in store.incidents() if i["incident_id"] == incident_id), None)
    if incident is None:
        raise HTTPException(404, "No such incident")
    text, note = llm_summary(incident, cfg)
    store.run("UPDATE incidents SET llm_text=?, llm_note=? WHERE incident_id=?", (text, note, incident_id))
    return {"text": text, "note": note}


@app.post("/send", dependencies=LOCKED)
def send(cfg=Depends(config), store=Depends(open_store)):
    """Sends every incident to GRC. Sending twice creates no duplicates."""
    runs_file = ROOT / cfg["integration"]["runs_file"]
    runs = load_runs(runs_file) if runs_file.exists() else []
    pairs = [(i, grc_report(i, store.actions(i["incident_id"]), runs)) for i in store.incidents()]
    samples = [f"{i['incident_id']}: not sent, it is synthetic sample data" for i, r in pairs if is_sample(i, r)]
    try:
        return {"lines": send_all([r for i, r in pairs if not is_sample(i, r)], store, cfg) + samples}
    except ValueError as error:
        raise HTTPException(400, str(error))
