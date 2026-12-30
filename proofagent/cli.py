"""Command line:  python -m proofagent.cli setup | ask | serve"""
import argparse
import asyncio
import json
import os
from pathlib import Path

KEYS = Path(os.environ.get("PROOFAGENT_KEYS", "keys"))


def setup():
    from .agent import Agent
    agent = Agent(KEYS)
    agent.sign_release()
    (KEYS / "trust.json").write_text(json.dumps(agent.trust, indent=2) + "\n")
    print(f"Keys in {KEYS}/, release signed. Publish {KEYS}/trust.json; keep the .pem files private.")


async def ask(question: str, policy: str, log: Path):
    from .agent import Agent
    from .verify import report, verify
    entries = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    seq, prev = (entries[-1]["seq"] + 1, entries[-1]["hash"]) if entries else (1, None)
    async with Agent(KEYS) as agent:
        out = await agent.ask(question, agent.workspace(), policy, seq, prev)
        print(f"\n{out['receipt']['answer']['text']}\n")
        print(report(verify(out["envelope"], agent.trust, question, out["salt"], agent.embedder)))
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a") as f:
        f.write(json.dumps({"seq": seq, "hash": out["hash"], "envelope": out["envelope"]}) + "\n")
    path = log.parent / f"{out['receipt']['receipt_id']}.json"
    path.write_text(json.dumps(out["envelope"], indent=2))
    print(f"\nReceipt: {path}\nSalt (only you have this): {out['salt']}")


def main():
    ap = argparse.ArgumentParser(prog="proofagent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup", help="create keys and sign this build, its policies and corpus as a release")
    a = sub.add_parser("ask", help="ask one question and save its receipt")
    a.add_argument("question")
    a.add_argument("--policy", default="hold", choices=["hold", "reread", "serve"])
    a.add_argument("--log", type=Path, default=Path("receipts/log.jsonl"))
    s = sub.add_parser("serve", help="run the web demo")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    if args.cmd == "setup":
        setup()
    elif args.cmd == "ask":
        asyncio.run(ask(args.question, args.policy, args.log))
    else:
        import uvicorn
        uvicorn.run("proofagent.web:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
