# Central console

One GUI for the whole project, at http://127.0.0.1:8080.

| Page | What you do there |
|---|---|
| Overview | Launch an autonomous attack by its website link, watch all three teams, and read the analytics (detection coverage, residual risk) |
| Exercises | For one run ID, see which of Red's findings Blue saw, how fast, and which it missed |
| Attack runs | Plan a Red run, approve it, watch it, stop it, read the reports, retest |
| Detection and response | Read Blue's incidents, approve, reject or undo actions, send incidents to GRC |
| GRC pages | Risks, treatments, breach notices, controls, mappings, regulations, policies, assets, AI models, calculators, audit trail |

## Start it

From the project root, with the stack running (`docker compose up -d --build`):

```
pip install -r red-team/requirements.txt -r console/requirements.txt
playwright install chromium
python -m console
```

On Windows, `start-console.cmd` does everything: it starts Docker Desktop, the stack and the
console, and opens the browser. `docker compose stop` stops the stack again. The console runs on
the host and not in Docker, because the Red agent inside it needs the host's browser and lab.

## Signing in

Sign in with your name and `CONSOLE_PASSWORD` from `.env`. It opens the whole system: every page
and every action. Leave it empty in `.env` to turn it off.

You can also sign in with one of the four service tokens. That lets you read everything, but an
action needs the token of its role, and the console asks for it the first time:

| Role | Can |
|---|---|
| `red` | Plan, approve, stop and retest runs |
| `blue` | Decide on response actions, send incidents |
| `grc` | Edit assets, propose and close treatments, review mappings, mark notices as sent |
| `ciso` | Sign off treatments and breach notices, review AI models |

The console password is handy for a demo. For real separation of duties, leave it empty and
give each person only their own token. Your name is recorded with
what you approve, but nothing proves that it is yours.

## Settings

Read from the environment, then `.env`, then `red-team/.env`.

| Variable | Default |
|---|---|
| `CONSOLE_PASSWORD` | empty: only the four tokens work |
| `CONSOLE_PORT` | `8080` |
| `GRC_BASE_URL` | `http://127.0.0.1:8000` |
| `BLUE_API_URL` | `http://127.0.0.1:8502` |
| `RED_RUNS_DIR` | `red-team/runs` |

To use Blue on the host with the real lab, and not in Docker, run this in `blue-team`
with `GRC_TOKEN` and `GRC_URL` set: `python -m uvicorn blueteam.api:app --port 8502`.
Then `live_actions` in `blue-team/config.yaml` applies, and approved actions are real.

## Safety

- It listens on 127.0.0.1 only. Do not publish it: it can start attacks and disable accounts.
- Red keeps its own limits even on the Overview's autonomous launch: the lab allowlist, step
  and time budgets, the stop button, and fixed checks (not the model) deciding what is proven.
  Only the approval step is skipped; the full-cycle version is `python -m autonomous`.
- The lab (localhost / 127.0.0.0/8 / the Docker subnet) is always in scope. To attack a host
  of your own, type it in the Overview launcher: a host that is not yet in scope asks you to
  confirm you are authorized to test it, once, then is remembered (saved to `runs/scope.json`,
  removable under "Authorized targets"). Only add hosts you own or have permission to test.
- A run ID with saved evidence is never overwritten.
- Restarting the console ends all sessions and forgets a plan that was not approved yet.

## Tests

`python -m pytest console` uses the real GRC app, Blue API and Red agent. Only the attacks are fake.
