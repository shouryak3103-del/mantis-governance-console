"""Vulnerability lookup against OSV.dev for detected third-party dependencies."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import httpx

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"

ECOSYSTEMS = {"dependencies": "npm", "devDependencies": "npm", "peerDependencies": "npm"}


@dataclass
class Package:
    name: str
    version: str
    ecosystem: str


@dataclass
class Vuln:
    package: str
    version: str
    vuln_id: str
    summary: str
    severity: str
    aliases: list[str] = field(default_factory=list)
    fixed: str = ""


def parse_package_json(text: str) -> list[Package]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    packages: list[Package] = []
    for section, ecosystem in ECOSYSTEMS.items():
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for name, version in block.items():
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            cleaned = version.lstrip("^~>=< ")
            if not cleaned or not cleaned[0].isdigit():
                continue
            packages.append(Package(name=name, version=cleaned, ecosystem=ecosystem))
    return packages[:40]


def _severity_from_osv(vuln: dict) -> str:
    for entry in vuln.get("severity", []) or []:
        score = str(entry.get("score", ""))
        if "CVSS" in score.upper() or entry.get("type", "").upper().startswith("CVSS"):
            num = score.split("/")[-1]
            try:
                value = float(num)
            except ValueError:
                continue
            if value >= 9.0:
                return "critical"
            if value >= 7.0:
                return "high"
            if value >= 4.0:
                return "medium"
            return "low"
    db = vuln.get("database_specific", {}) or {}
    sev = str(db.get("severity", "")).lower()
    return sev if sev in {"critical", "high", "medium", "low"} else "medium"


async def lookup(packages: list[Package]) -> list[Vuln]:
    if not packages:
        return []
    queries = [{"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version} for p in packages]
    try:
        async with httpx.AsyncClient(timeout=25.0, headers={"User-Agent": "MANTIS/1.0"}) as client:
            resp = await client.post(OSV_BATCH, json={"queries": queries})
            resp.raise_for_status()
            results = resp.json().get("results", [])
            ids: list[tuple[Package, str]] = []
            for pkg, result in zip(packages, results):
                for entry in (result or {}).get("vulns", []) or []:
                    ids.append((pkg, entry.get("id", "")))
            details = await _fetch_details(client, [vid for _, vid in ids])
    except (httpx.HTTPError, ValueError):
        return []

    vulns: list[Vuln] = []
    for pkg, vid in ids:
        detail = details.get(vid, {})
        fixed = ""
        for affected in detail.get("affected", []) or []:
            for rng in affected.get("ranges", []) or []:
                for event in rng.get("events", []) or []:
                    if event.get("fixed"):
                        fixed = event["fixed"]
        vulns.append(
            Vuln(
                package=pkg.name,
                version=pkg.version,
                vuln_id=vid,
                summary=(detail.get("summary") or detail.get("details", "")[:160] or "No summary"),
                severity=_severity_from_osv(detail),
                aliases=[a for a in detail.get("aliases", []) or [] if a.startswith("CVE-")][:3],
                fixed=fixed,
            )
        )
    return vulns


async def _fetch_details(client: httpx.AsyncClient, ids: list[str]) -> dict[str, dict]:
    unique = list(dict.fromkeys(i for i in ids if i))[:60]
    out: dict[str, dict] = {}

    async def one(vid: str) -> None:
        try:
            r = await client.get(OSV_VULN + vid)
            if r.status_code == 200:
                out[vid] = r.json()
        except httpx.HTTPError:
            return

    await _gather_bounded(one, unique)
    return out


async def _gather_bounded(fn, items, limit: int = 8) -> None:
    import asyncio

    sem = asyncio.Semaphore(limit)

    async def wrapped(item):
        async with sem:
            await fn(item)

    await asyncio.gather(*(wrapped(i) for i in items))
