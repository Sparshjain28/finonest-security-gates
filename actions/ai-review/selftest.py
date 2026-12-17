#!/usr/bin/env python3
"""Prove that the AI provider, key and model ids work, once, on the machine that runs the gate.

It sends a tiny harmless prompt (no code, nothing private) to each model tier the reviewers use,
and checks that the model answers by calling the findings tool. Costs a fraction of a cent.

  OPENAI_API_KEY=... python actions/ai-review/selftest.py
  python actions/ai-review/selftest.py --provider anthropic     # try another provider
"""
from __future__ import annotations

import argparse
import sys

import yaml

import providers
import run_review as rr


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", default=None, help="openai | anthropic | gemini (default: from config)")
    args = ap.parse_args(argv)

    cfg = yaml.safe_load((rr.HERE.parent.parent / "config" / "default.yml").read_text())
    if args.provider:
        cfg["provider"] = args.provider
    tiers = {ag.get("model", "deep") for ag in cfg.get("agents", [])} or {"deep"}
    try:
        models = providers.resolve_models(cfg, tiers)
        provider = providers.get_provider(cfg)
    except providers.ProviderError as e:
        print(f"FAIL  {e}")
        return 1

    ok = True
    for tier, model in models.items():
        try:
            found, usage = provider.run(
                model, "You are a connectivity test for a code review tool.",
                "Call report_findings with an empty findings list.", rr.FINDINGS_TOOL, 8000)
            print(f"OK    {cfg['provider']} / {tier} / {model}: tool call received, "
                  f"{len(found)} findings, tokens in={usage['in']} out={usage['out']}")
        except Exception as e:  # report every tier, then fail
            ok = False
            print(f"FAIL  {cfg['provider']} / {tier} / {model}: {type(e).__name__}: {e}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
