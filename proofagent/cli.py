"""Command line:  python -m proofagent.cli setup | serve | keeper | ask"""
import argparse
import asyncio
import json
import os
from pathlib import Path

KEYS = Path(os.environ.get("PROOFAGENT_KEYS", "keys"))
PORT = int(os.environ.get("PORT", "8000"))


def setup():
    from .corpus import Corpus
    from .crypto import ensure_keys
    from .embed import Embedder
    from .release import ROOT, load_lock
    trust = ensure_keys(KEYS)
    (KEYS / "trust.json").write_text(json.dumps(trust, indent=2) + "\n")
    lock = Corpus(ROOT / "corpus", Embedder(), load_lock()).lock()
    (ROOT / "corpus.lock.json").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    print(f"Keys in {KEYS}/, rulebook locked in corpus.lock.json. Keep the .pem files private.")


async def ask(question: str, policy: str, log: Path):
    from .agent import Agent
    from .keeper_client import connect
    from .verify import report, verify
    entries = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    seq, prev = (entries[-1]["seq"] + 1, entries[-1]["hash"]) if entries else (1, None)
    async with connect(KEYS) as keeper:
        agent = Agent(keeper)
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
    sub.add_parser("setup", help="create keys and lock the rulebook's released versions")
    s = sub.add_parser("serve", help="run the web demo; starts its own key service unless KEEPER_URL is set")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=PORT)
    k = sub.add_parser("keeper", help="run the key service on its own")
    k.add_argument("--port", type=int, default=PORT)
    k.add_argument("--loopback", action="store_true", help="this machine only, and stop with the parent process")
    a = sub.add_parser("ask", help="ask one question and save its receipt")
    a.add_argument("question")
    a.add_argument("--policy", default="hold", choices=["hold", "reread", "serve"])
    a.add_argument("--log", type=Path, default=Path("receipts/log.jsonl"))
    args = ap.parse_args()
    if args.cmd == "setup":
        setup()
    elif args.cmd == "ask":
        asyncio.run(ask(args.question, args.policy, args.log))
    elif args.cmd == "keeper":
        from .keeper import run
        run(KEYS, args.port, args.loopback)
    else:
        import uvicorn
        uvicorn.run("proofagent.web:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
