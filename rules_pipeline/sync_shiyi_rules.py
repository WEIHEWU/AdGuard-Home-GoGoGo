#!/usr/bin/env python3
"""
AdGuard-Home-GoGoGo Dual-Mode Shiyi Rules Sync & Purifier.

Fetches upstream liuzq2002/shiyi (shiyi-block.txt & shiyi-allow.txt) and
GOODBYEADS (dns.txt & allow.txt) over raw.githubusercontent.com, strips
domestic-only / false-positive / over-broad wildcard entries, repairs minor
syntax defects (missing `^` before `$important`), merges GoGoGo's exclusive
overseas/banking/LAN/privacy rules, deduplicates against GOODBYEADS, and emits
deterministic `shiyi-gogogo-block.txt` and `shiyi-gogogo-allow.txt`.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import urllib.request

SHIYI_BLOCK_URL = "https://raw.githubusercontent.com/liuzq2002/shiyi/main/shiyi-block.txt"
SHIYI_ALLOW_URL = "https://raw.githubusercontent.com/liuzq2002/shiyi/main/shiyi-allow.txt"
GOODBYEADS_BLOCK_URL = "https://raw.githubusercontent.com/8680/GOODBYEADS/master/data/rules/dns.txt"
GOODBYEADS_ALLOW_URL = "https://raw.githubusercontent.com/8680/GOODBYEADS/master/data/rules/allow.txt"

MISSING_CARET_RE = re.compile(r"^(\|\|[a-z0-9.*_-]+)(\$important)$", re.IGNORECASE)
OVERBROAD_WILDCARD_RE = re.compile(r"^\|\|[a-z0-9-]{1,4}\.\*\^", re.IGNORECASE)
DOMAIN_EXTRACT_RE = re.compile(r"^(?:@@)?(?:\|\|)?([^/^$*]+)")


def fetch_lines(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "AdGuard-Home-GoGoGo-RulesSync/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read().decode("utf-8", errors="replace")
    if "<html" in data[:512].lower():
        raise RuntimeError(f"Unexpected HTML response from {url}")
    return [line.strip() for line in data.splitlines()]


def load_local_lines(path: pathlib.Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith(("#", "!"))
    ]


def normalize_rule_syntax(rule: str) -> str:
    r = rule.strip()
    if r.endswith("'") and not r.startswith("'"):
        r = r.rstrip("'")
    m = MISSING_CARET_RE.match(r)
    if m:
        r = f"{m.group(1)}^{m.group(2)}"
    return r


def extract_host(rule: str) -> str:
    m = DOMAIN_EXTRACT_RE.match(rule)
    if not m:
        return ""
    return m.group(1).strip(".").lower()


def is_excluded_block(rule: str, excluded_domains: set[str]) -> bool:
    if OVERBROAD_WILDCARD_RE.match(rule):
        return True
    host = extract_host(rule)
    if not host:
        return False
    for bad in excluded_domains:
        if host == bad or host.endswith("." + bad):
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync and purify shiyi rules for AdGuard-Home-GoGoGo")
    parser.add_argument("--out-dir", required=True, help="Output directory for shiyi-gogogo-{block,allow}.txt")
    args = parser.parse_args()

    pipeline_dir = pathlib.Path(__file__).resolve().parent
    out_dir = pathlib.Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    excluded_domains = set(load_local_lines(pipeline_dir / "excluded_upstream_patterns.txt"))
    extra_block = load_local_lines(pipeline_dir / "gogogo_extra_block.txt")
    extra_allow = load_local_lines(pipeline_dir / "gogogo_extra_allow.txt")

    shiyi_block_raw = fetch_lines(SHIYI_BLOCK_URL)
    shiyi_allow_raw = fetch_lines(SHIYI_ALLOW_URL)
    gba_block_raw = fetch_lines(GOODBYEADS_BLOCK_URL)
    gba_allow_raw = fetch_lines(GOODBYEADS_ALLOW_URL)

    shiyi_block_active = [
        normalize_rule_syntax(l)
        for l in shiyi_block_raw
        if l and not l.startswith(("!", "#"))
    ]
    shiyi_allow_active = [
        normalize_rule_syntax(l)
        for l in shiyi_allow_raw
        if l and not l.startswith(("!", "#"))
    ]

    if len(shiyi_block_active) < 500 or len(shiyi_allow_active) < 50:
        raise RuntimeError(
            f"Upstream sanity check failed: block={len(shiyi_block_active)}, allow={len(shiyi_allow_active)}"
        )

    gba_block_set = {l for l in gba_block_raw if l and not l.startswith(("!", "#"))}
    gba_allow_set = {l for l in gba_allow_raw if l and not l.startswith(("!", "#"))}

    # 1. Build purified allow list (shiyi-allow + gogogo_extra_allow)
    final_allow: list[str] = []
    seen_allow: set[str] = set()
    overly_broad_allow = {
        "@@||shouji.sogou.com^$important",
        "@@||googleapis.com^$important",
    }
    for src in (extra_allow, shiyi_allow_active):
        for raw_rule in src:
            r = normalize_rule_syntax(raw_rule)
            if not r or r in overly_broad_allow:
                continue
            # AdGuard Home DNSEngine synthesizes "http://<hostname>"; @@|https:// rules never match.
            if r.startswith("@@|https://"):
                continue
            # Repair missing `||` domain anchor on bare allow rules (e.g. @@shouji.360.cn^$important).
            r = re.sub(r"^@@([a-z0-9][a-z0-9.-]*\^)", r"@@||\1", r, flags=re.IGNORECASE)
            if r in seen_allow:
                continue
            # Keep $important allow rules even if GOODBYEADS has a non-$important variant,
            # because $important allow is required to beat $important blocks.
            if r in gba_allow_set and "$important" not in r:
                continue
            seen_allow.add(r)
            final_allow.append(r)

    allow_hosts_important = {
        extract_host(r)
        for r in final_allow
        if "$important" in r and "denyallow=" not in r and extract_host(r)
    }

    # 2. Build purified block list (purified shiyi-block + gogogo_extra_block)
    final_block: list[str] = []
    seen_block: set[str] = set()
    stripped_count = 0
    for src, check_excluded in ((shiyi_block_active, True), (extra_block, True)):
        for raw_rule in src:
            r = normalize_rule_syntax(raw_rule)
            if not r or r.startswith("@@"):
                continue
            if check_excluded and is_excluded_block(r, excluded_domains):
                stripped_count += 1
                continue
            host = extract_host(r)
            if host and host in allow_hosts_important:
                stripped_count += 1
                continue
            if r in seen_block or r in gba_block_set:
                continue
            seen_block.add(r)
            final_block.append(r)

    block_header = [
        "! Title: 拾遗 · AdGuard-Home-GoGoGo 双模净化拦截规则",
        "! Description: 基于 liuzq2002/shiyi 每日自动同步净化（剔除 Google/系统误杀与危险通配符）并融合 GoGoGo 海外/全球隐私规则",
        "! Homepage: https://github.com/WEIHEWU/AdGuard-Home-GoGoGo",
        f"! Rules count: {len(final_block)}",
        "",
    ]
    allow_header = [
        "! Title: 拾遗 · AdGuard-Home-GoGoGo 双模净化放行规则",
        "! Description: 融合 liuzq2002/shiyi 国内应用防误杀与 GoGoGo 海外银行/政务/高校/Google/局域网核心放行规则",
        "! Homepage: https://github.com/WEIHEWU/AdGuard-Home-GoGoGo",
        f"! Rules count: {len(final_allow)}",
        "",
    ]

    block_path = out_dir / "shiyi-gogogo-block.txt"
    allow_path = out_dir / "shiyi-gogogo-allow.txt"
    block_path.write_text("\n".join(block_header + final_block) + "\n", encoding="utf-8")
    allow_path.write_text("\n".join(allow_header + final_allow) + "\n", encoding="utf-8")

    print(
        f"Generated shiyi-gogogo-block.txt ({len(final_block)} rules, stripped {stripped_count}) "
        f"and shiyi-gogogo-allow.txt ({len(final_allow)} rules) in {out_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
