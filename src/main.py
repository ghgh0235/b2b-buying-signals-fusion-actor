"""Apify Actor entrypoint for B2B Buying Signals Fusion & Change Monitor (v1.0)."""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import json
import os
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import domain_engine, sec_engine
from src.fusion_engine import (
    DEFAULT_STATE_STORE,
    FusionOptions,
    apply_fusion_diff,
    compact_fusion_record,
    enrich_account_by_domain,
    enrich_funded_startup_record,
    make_entity_key,
    sanitize_store_name,
)

PPE_EVENT_NAME = "account-profile-enriched"


async def _atomic_push(Actor: Any, payload: dict[str, Any], *, should_charge: bool) -> bool:
    if not should_charge:
        await Actor.push_data(payload)
        return False
    try:
        charge_res = await Actor.push_data(payload, charged_event_name=PPE_EVENT_NAME)
        return bool(getattr(charge_res, "event_charge_limit_reached", False))
    except TypeError:
        await Actor.push_data(payload)
        try:
            charge_res = await Actor.charge(event_name=PPE_EVENT_NAME, count=1)
            return bool(getattr(charge_res, "event_charge_limit_reached", False))
        except Exception as exc:
            Actor.log.debug(f"PPE charge skipped/not active: {exc}")
            return False
    except Exception as exc:
        Actor.log.debug(f"PPE atomic push fallback ({exc}); pushing uncharged.")
        await Actor.push_data(payload)
        return False


async def run_apify_actor() -> None:
    from apify import Actor

    async with Actor:
        actor_input: dict[str, Any] = await Actor.get_input() or {}
        mode = str(actor_input.get("mode") or "account_list")
        if mode not in ("account_list", "funded_startup_discovery"):
            mode = "account_list"

        max_accounts = max(1, min(250, int(actor_input.get("maxAccounts", 15))))
        max_concurrency = max(1, min(10, int(actor_input.get("maxConcurrency", 5))))
        output_profile = str(actor_input.get("outputProfile") or "standard").lower()
        track_changes = bool(actor_input.get("trackChanges", False))
        only_output_changes = bool(actor_input.get("onlyOutputChanges", False))
        store_name = sanitize_store_name(actor_input.get("stateStoreName"), DEFAULT_STATE_STORE)

        opts = FusionOptions(
            mode=mode,
            check_sec_funding=bool(actor_input.get("checkSecFunding", True)),
            days_back=max(1, min(180, int(actor_input.get("daysBack", 7)))),
            max_accounts=max_accounts,
            industry_filter=str(actor_input.get("industryFilter") or ""),
            state_filter=str(actor_input.get("stateFilter") or ""),
            timeout_seconds=10.0,
        )

        state_store = None
        if track_changes:
            state_store = await Actor.open_key_value_store(name=store_name)
            Actor.log.info(f"Persistent Fusion Change Tracking enabled (Named KV Store: '{store_name}').")

        loop = asyncio.get_running_loop()
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_concurrency)
        sem = asyncio.Semaphore(max_concurrency)
        stop_due_to_budget = asyncio.Event()
        counters = {"checked": 0, "pushed": 0, "changed": 0, "baseline_initialized": 0, "unchanged": 0}

        async def _emit_and_persist(profile: dict[str, Any], entity_id: str) -> None:
            counters["checked"] += 1
            emit_row = True
            next_snap: dict[str, Any] | None = None
            ent_key = make_entity_key(entity_id)

            if track_changes and state_store is not None:
                prev = await state_store.get_value(ent_key)
                diff_fields, next_snap = apply_fusion_diff(profile, prev if isinstance(prev, dict) else None)
                profile.update(diff_fields)
                st = diff_fields["change_status"]
                if st in counters:
                    counters[st] += 1
                if only_output_changes and st not in ("changed", "baseline_initialized"):
                    emit_row = False

            should_charge = int(profile.get("pillars_succeeded") or 0) > 0
            if emit_row:
                out_row = compact_fusion_record(profile) if output_profile == "compact" else profile
                budget_reached = await _atomic_push(Actor, out_row, should_charge=should_charge)
                counters["pushed"] += 1
                if budget_reached:
                    Actor.log.info("User maxTotalChargeUsd budget reached; stopping cleanly.")
                    stop_due_to_budget.set()
                    return

            if track_changes and state_store is not None and next_snap is not None:
                await state_store.set_value(ent_key, next_snap)

        try:
            if mode == "account_list":
                raw_domains = actor_input.get("domains") or []
                if isinstance(raw_domains, str):
                    raw_domains = [line.strip() for line in raw_domains.splitlines() if line.strip()]
                seen: set[str] = set()
                unique_domains: list[str] = []
                for raw in raw_domains:
                    norm = domain_engine.normalize_domain(str(raw))
                    if norm and norm not in seen:
                        seen.add(norm)
                        unique_domains.append(norm)
                    if len(unique_domains) >= max_accounts:
                        break
                if not unique_domains:
                    Actor.log.warning("No valid domains provided for account_list mode.")
                    return

                Actor.log.info(f"Fusing signals for {len(unique_domains)} target account(s) (concurrency={max_concurrency}).")

                async def _run_dom(dom: str) -> None:
                    if stop_due_to_budget.is_set():
                        return
                    async with sem:
                        if stop_due_to_budget.is_set():
                            return
                        prof = await loop.run_in_executor(executor, enrich_account_by_domain, dom, opts)
                        await _emit_and_persist(prof, dom)

                await asyncio.gather(*(_run_dom(d) for d in unique_domains))
            else:
                sec_opts = sec_engine.FormDOptions(
                    days_back=opts.days_back,
                    max_filings=max_accounts,
                    exclude_pooled_funds=True,
                    include_amendments=False,
                    include_prior_history=True,
                    resolve_domains=True,
                    industry_filter=opts.industry_filter,
                    state_filter=opts.state_filter,
                    timeout_seconds=opts.timeout_seconds,
                )
                Actor.log.info(f"Running funded_startup_discovery (daysBack={opts.days_back}, maxAccounts={max_accounts}).")
                sec_rows = await loop.run_in_executor(executor, sec_engine.extract_form_d_filings, sec_opts)

                async def _run_sec(srow: dict[str, Any]) -> None:
                    if stop_due_to_budget.is_set():
                        return
                    async with sem:
                        if stop_due_to_budget.is_set():
                            return
                        prof = await loop.run_in_executor(executor, enrich_funded_startup_record, srow, opts)
                        eid = prof.get("domain") or srow.get("cik") or srow.get("company_name") or ""
                        await _emit_and_persist(prof, str(eid))

                await asyncio.gather(*(_run_sec(r) for r in sec_rows))
        finally:
            executor.shutdown(wait=False)

        if track_changes:
            await Actor.set_value("MONITORING_SUMMARY", {"state_store_name": store_name, **counters})

        Actor.log.info(f"Fusion complete: checked={counters['checked']}, pushed={counters['pushed']}, changed={counters['changed']}.")


def run_local_cli(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run B2B Buying Signals Fusion locally.")
    parser.add_argument("domains", nargs="*", help="Target account domains (account_list mode)")
    parser.add_argument("--mode", choices=["account_list", "funded_startup_discovery"], default="account_list")
    parser.add_argument("--no-sec", action="store_true", help="Skip SEC lookup in account_list mode")
    parser.add_argument("--days-back", type=int, default=7)
    parser.add_argument("--max-accounts", type=int, default=5)
    parser.add_argument("--profile", choices=["standard", "compact"], default="compact")
    args = parser.parse_args(argv)

    opts = FusionOptions(
        mode=args.mode,
        check_sec_funding=not args.no_sec,
        days_back=args.days_back,
        max_accounts=args.max_accounts,
    )
    results: list[dict[str, Any]] = []
    if args.mode == "account_list":
        targets = args.domains or ["linear.app", "clay.com"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(5, len(targets))) as pool:
            results = list(pool.map(lambda d: enrich_account_by_domain(d, opts), targets))
    else:
        sec_opts = sec_engine.FormDOptions(
            days_back=opts.days_back,
            max_filings=opts.max_accounts,
            exclude_pooled_funds=True,
            include_prior_history=True,
            resolve_domains=True,
        )
        sec_rows = sec_engine.extract_form_d_filings(sec_opts)
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(lambda r: enrich_funded_startup_record(r, opts), sec_rows))

    if args.profile == "compact":
        results = [compact_fusion_record(r) for r in results]
    print(json.dumps(results, indent=2, ensure_ascii=False))


def _has_apify_sdk() -> bool:
    try:
        import apify  # noqa: F401
        return True
    except ImportError:
        return False


def main() -> None:
    if os.environ.get("APIFY_IS_AT_HOME") == "1" or (len(sys.argv) == 1 and _has_apify_sdk()):
        asyncio.run(run_apify_actor())
    else:
        run_local_cli()


if __name__ == "__main__":
    main()
