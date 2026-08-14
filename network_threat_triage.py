#!/usr/bin/env python3

from __future__ import annotations

import argparse
import configparser
import csv
import html
import ipaddress
import json
import logging
import os
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import requests


LOGGER = logging.getLogger("network_threat_triage")


class ConfigurationError(ValueError):
    """Raised when a required setting is absent or invalid."""


@dataclass(frozen=True)
class Settings:
    """Validated application settings loaded from the INI file."""

    base_url: str
    max_age_days: int
    timeout_seconds: int
    api_key_env: str
    suspicious_score: int
    high_risk_score: int
    max_queries: int
    offline_database: Path


@dataclass
class ThreatResult:
    """Normalized intelligence returned by either AbuseIPDB or offline data."""

    ip_address: str
    query_status: str
    abuse_confidence_score: int | None = None
    country_code: str = ""
    usage_type: str = ""
    isp: str = ""
    domain: str = ""
    total_reports: int | None = None
    last_reported_at: str = ""
    source: str = ""
    error: str = ""


@dataclass
class RunStatistics:
    """Counts displayed to the analyst and included in the JSON report."""

    total_connections: int = 0
    unique_remote_addresses: int = 0
    live_api_queries: int = 0
    offline_lookups: int = 0
    skipped_non_public: int = 0
    invalid_addresses: int = 0
    query_errors: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Enrich PowerShell network-connection artefacts with AbuseIPDB "
            "and generate structured analyst reports."
        )
    )
    parser.add_argument("--input", required=True, type=Path, help="Input connection CSV")
    parser.add_argument(
        "--config", default=Path("config.ini"), type=Path, help="INI configuration file"
    )
    parser.add_argument(
        "--output-dir", default=Path("results"), type=Path, help="Report output directory"
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use simulated local intelligence instead of making API requests",
    )
    parser.add_argument(
        "--offline-database",
        type=Path,
        help="Override the simulated intelligence JSON path from config.ini",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable debug terminal logging")
    return parser.parse_args(argv)


def configure_logging(output_dir: Path, verbose: bool) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    LOGGER.setLevel(logging.DEBUG)
    LOGGER.handlers.clear()

    file_handler = logging.FileHandler(output_dir / "triage.log", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)sZ | %(levelname)s | %(message)s", "%Y-%m-%dT%H:%M:%S")
    )

    terminal_handler = logging.StreamHandler()
    terminal_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    terminal_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))

    LOGGER.addHandler(file_handler)
    LOGGER.addHandler(terminal_handler)


def _required(parser: configparser.ConfigParser, section: str, option: str) -> str:
    if not parser.has_section(section):
        raise ConfigurationError(f"Missing configuration section [{section}]")
    value = parser.get(section, option, fallback="").strip()
    if not value:
        raise ConfigurationError(f"Missing configuration value [{section}] {option}")
    return value


def _bounded_integer(
    parser: configparser.ConfigParser,
    section: str,
    option: str,
    minimum: int,
    maximum: int,
) -> int:
    raw_value = _required(parser, section, option)
    try:
        value = int(raw_value)
    except ValueError as exc:
        raise ConfigurationError(f"[{section}] {option} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ConfigurationError(
            f"[{section}] {option} must be between {minimum} and {maximum}"
        )
    return value


def load_settings(config_path: Path) -> Settings:
    if not config_path.is_file():
        raise ConfigurationError(f"Configuration file not found: {config_path}")

    parser = configparser.ConfigParser(interpolation=None)
    try:
        with config_path.open("r", encoding="utf-8") as handle:
            parser.read_file(handle)
    except (OSError, configparser.Error) as exc:
        raise ConfigurationError(f"Unable to read configuration: {exc}") from exc

    suspicious = _bounded_integer(parser, "analysis", "suspicious_score", 1, 100)
    high = _bounded_integer(parser, "analysis", "high_risk_score", 1, 100)
    if high <= suspicious:
        raise ConfigurationError("high_risk_score must be greater than suspicious_score")

    offline_value = _required(parser, "analysis", "offline_database")
    offline_path = Path(offline_value)
    if not offline_path.is_absolute():
        offline_path = (config_path.parent / offline_path).resolve()

    return Settings(
        base_url=_required(parser, "abuseipdb", "base_url"),
        max_age_days=_bounded_integer(parser, "abuseipdb", "max_age_days", 1, 365),
        timeout_seconds=_bounded_integer(parser, "abuseipdb", "timeout_seconds", 1, 120),
        api_key_env=_required(parser, "abuseipdb", "api_key_env"),
        suspicious_score=suspicious,
        high_risk_score=high,
        max_queries=_bounded_integer(parser, "analysis", "max_queries", 1, 1000),
        offline_database=offline_path,
    )


def read_connections(csv_path: Path) -> list[dict[str, str]]:
    if not csv_path.is_file():
        raise FileNotFoundError(f"Input CSV not found: {csv_path}")

    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise ValueError("Input CSV has no header row")
            normalized = {name.strip().lower() for name in reader.fieldnames if name}
            required = {"remote_address", "remote_port", "process_name"}
            missing = sorted(required - normalized)
            if missing:
                raise ValueError(f"Input CSV is missing columns: {', '.join(missing)}")

            rows: list[dict[str, str]] = []
            for row_number, source_row in enumerate(reader, start=2):
                row = {
                    (key or "").strip().lower(): (value or "").strip()
                    for key, value in source_row.items()
                }
                if not any(row.values()):
                    continue
                row["source_row"] = str(row_number)
                rows.append(row)
    except (OSError, csv.Error) as exc:
        raise ValueError(f"Unable to parse input CSV: {exc}") from exc

    if not rows:
        LOGGER.warning("The input CSV contains no connection records")
    return rows


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = value.strip().strip("[]")
    if not candidate or candidate in {"0.0.0.0", "::", "*"}:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def load_offline_database(database_path: Path) -> dict[str, dict[str, Any]]:
    if not database_path.is_file():
        raise FileNotFoundError(f"Offline intelligence database not found: {database_path}")
    try:
        with database_path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read offline intelligence database: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Offline intelligence database must contain a JSON object")
    return {
        str(ip): details
        for ip, details in payload.items()
        if ip != "_metadata" and isinstance(details, dict)
    }


def normalize_threat_payload(ip_address: str, data: dict[str, Any], source: str) -> ThreatResult:
    score_value = data.get("abuseConfidenceScore", 0)
    report_value = data.get("totalReports", 0)
    try:
        score = max(0, min(100, int(score_value)))
    except (TypeError, ValueError):
        score = 0
    try:
        reports = max(0, int(report_value))
    except (TypeError, ValueError):
        reports = 0

    return ThreatResult(
        ip_address=ip_address,
        query_status="offline_simulated" if source == "Offline simulation" else "queried",
        abuse_confidence_score=score,
        country_code=str(data.get("countryCode") or ""),
        usage_type=str(data.get("usageType") or ""),
        isp=str(data.get("isp") or ""),
        domain=str(data.get("domain") or ""),
        total_reports=reports,
        last_reported_at=str(data.get("lastReportedAt") or ""),
        source=source,
    )


def query_abuseipdb(
    session: requests.Session,
    ip_address: str,
    settings: Settings,
) -> ThreatResult:
    try:
        response = session.get(
            settings.base_url,
            params={"ipAddress": ip_address, "maxAgeInDays": settings.max_age_days},
            timeout=settings.timeout_seconds,
        )
        response.raise_for_status()
        payload = response.json()
        data = payload["data"]
        if not isinstance(data, dict):
            raise ValueError("API data property is not an object")
        return normalize_threat_payload(ip_address, data, "AbuseIPDB API v2")
    except (requests.RequestException, ValueError, KeyError) as exc:
        LOGGER.error("Threat-intelligence query failed for %s: %s", ip_address, exc)
        return ThreatResult(
            ip_address=ip_address,
            query_status="error",
            source="AbuseIPDB API v2",
            error=str(exc),
        )


def collect_intelligence(
    addresses: Iterable[str],
    settings: Settings,
    offline: bool,
    offline_database_path: Path,
    statistics: RunStatistics,
) -> dict[str, ThreatResult]:
    unique_addresses = sorted(set(addresses), key=lambda value: (":" in value, value))
    statistics.unique_remote_addresses = len(unique_addresses)
    results: dict[str, ThreatResult] = {}

    if offline:
        offline_database = load_offline_database(offline_database_path)
        for ip_address in unique_addresses:
            details = offline_database.get(ip_address, {})
            results[ip_address] = normalize_threat_payload(
                ip_address, details, "Offline simulation"
            )
            statistics.offline_lookups += 1
        return results

    api_key = os.environ.get(settings.api_key_env, "").strip()
    if not api_key:
        raise ConfigurationError(
            f"Environment variable {settings.api_key_env} is not set. "
            "Set it or run with --offline."
        )

    session = requests.Session()
    session.headers.update({"Key": api_key, "Accept": "application/json"})
    queried = 0
    try:
        for ip_address in unique_addresses:
            parsed = parse_ip(ip_address)
            if parsed is None:
                statistics.invalid_addresses += 1
                results[ip_address] = ThreatResult(
                    ip_address=ip_address,
                    query_status="invalid",
                    source="Local validation",
                    error="Invalid or wildcard IP address",
                )
                continue
            if not parsed.is_global:
                statistics.skipped_non_public += 1
                results[ip_address] = ThreatResult(
                    ip_address=ip_address,
                    query_status="skipped_non_public",
                    source="Local validation",
                )
                continue
            if queried >= settings.max_queries:
                results[ip_address] = ThreatResult(
                    ip_address=ip_address,
                    query_status="skipped_query_limit",
                    source="Local query limit",
                )
                continue

            result = query_abuseipdb(session, ip_address, settings)
            results[ip_address] = result
            queried += 1
            statistics.live_api_queries += 1
            if result.query_status == "error":
                statistics.query_errors += 1
    finally:
        session.close()

    return results


def classify_result(result: ThreatResult, settings: Settings) -> tuple[str, int, str]:
    if result.query_status in {"invalid", "error"}:
        return "ERROR", 5, "Resolve the collection or API error, then repeat the lookup."
    if result.query_status.startswith("skipped"):
        return (
            "NOT QUERIED",
            4,
            "Review using internal logs and asset context; this address was not sent externally.",
        )

    score = result.abuse_confidence_score or 0
    if score >= settings.high_risk_score:
        return (
            "HIGH",
            0,
            "Validate the process and destination immediately; isolate the host if activity is unauthorized.",
        )
    if score >= settings.suspicious_score:
        return (
            "MEDIUM",
            1,
            "Review process path, hash, owner and related event logs; block only after validation.",
        )
    if score > 0:
        return (
            "LOW",
            2,
            "Confirm the business purpose and monitor for repeated or unusual connections.",
        )
    return (
        "CLEAR",
        3,
        "No recent reputation reports were returned; continue contextual investigation.",
    )


def enrich_connections(
    connections: list[dict[str, str]],
    intelligence: dict[str, ThreatResult],
    settings: Settings,
    statistics: RunStatistics,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for connection in connections:
        ip_address = connection.get("remote_address", "")
        result = intelligence.get(
            ip_address,
            ThreatResult(
                ip_address=ip_address,
                query_status="invalid",
                source="Local validation",
                error="Remote address was missing or invalid",
            ),
        )
        risk, priority, recommendation = classify_result(result, settings)
        if risk == "HIGH":
            statistics.high_findings += 1
        elif risk == "MEDIUM":
            statistics.medium_findings += 1
        elif risk == "LOW":
            statistics.low_findings += 1

        finding: dict[str, Any] = dict(connection)
        finding.update(asdict(result))
        finding["risk_level"] = risk
        finding["priority_order"] = priority
        finding["analyst_recommendation"] = recommendation
        findings.append(finding)

    return sorted(
        findings,
        key=lambda item: (
            int(item["priority_order"]),
            -(item.get("abuse_confidence_score") or 0),
            item.get("remote_address", ""),
        ),
    )


def write_csv_report(findings: list[dict[str, Any]], output_path: Path) -> None:
    preferred_fields = [
        "risk_level",
        "abuse_confidence_score",
        "remote_address",
        "remote_port",
        "state",
        "process_name",
        "owning_process_id",
        "process_path",
        "process_sha256",
        "local_address",
        "local_port",
        "hostname",
        "timestamp_utc",
        "query_status",
        "country_code",
        "usage_type",
        "isp",
        "domain",
        "total_reports",
        "last_reported_at",
        "source",
        "analyst_recommendation",
        "error",
    ]
    extra_fields = sorted(
        {key for finding in findings for key in finding} - set(preferred_fields) - {"priority_order"}
    )
    fields = preferred_fields + extra_fields

    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(findings)


def write_json_report(
    findings: list[dict[str, Any]],
    statistics: RunStatistics,
    settings: Settings,
    offline: bool,
    input_path: Path,
    output_path: Path,
) -> None:
    payload = {
        "report_metadata": {
            "title": "Network Threat-Intelligence Triage Report",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "mode": "offline_simulation" if offline else "live_api",
            "input_file": input_path.name,
            "intelligence_source": "Simulated local data" if offline else "AbuseIPDB API v2",
            "data_notice": (
                "All threat-intelligence values are simulated for safe demonstration."
                if offline
                else "Reputation is supporting evidence and must be validated in system context."
            ),
            "thresholds": {
                "medium": settings.suspicious_score,
                "high": settings.high_risk_score,
            },
        },
        "statistics": asdict(statistics),
        "findings": findings,
    }
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def _html_table_rows(findings: list[dict[str, Any]]) -> str:
    rows: list[str] = []
    for finding in findings:
        risk = str(finding.get("risk_level", "ERROR"))
        css_class = risk.lower().replace(" ", "-")
        score = finding.get("abuse_confidence_score")
        score_text = "N/A" if score is None else str(score)
        rows.append(
            "<tr>"
            f'<td><span class="badge {html.escape(css_class)}">{html.escape(risk)}</span></td>'
            f"<td>{html.escape(score_text)}</td>"
            f"<td><code>{html.escape(str(finding.get('remote_address', '')))}</code>:"
            f"{html.escape(str(finding.get('remote_port', '')))}</td>"
            f"<td>{html.escape(str(finding.get('process_name', '')))}</td>"
            f"<td>{html.escape(str(finding.get('query_status', '')))}</td>"
            f"<td>{html.escape(str(finding.get('total_reports', '')))}</td>"
            f"<td>{html.escape(str(finding.get('analyst_recommendation', '')))}</td>"
            "</tr>"
        )
    return "\n".join(rows) or '<tr><td colspan="7">No connections were collected.</td></tr>'


def write_html_report(
    findings: list[dict[str, Any]],
    statistics: RunStatistics,
    offline: bool,
    output_path: Path,
) -> None:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    mode_label = "OFFLINE SIMULATION" if offline else "LIVE API"
    notice = (
        "Safe demonstration: IP addresses and reputation values in this report are simulated."
        if offline
        else "Live reputation data is contextual evidence, not an automatic blocking decision."
    )
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Network Threat-Intelligence Triage Report</title>
  <style>
    :root {{ --navy:#0b2545; --blue:#2e74b5; --line:#dce3ea; --paper:#fff; --bg:#f4f6f9; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; background:var(--bg); color:#17212b; font:15px/1.45 Arial,sans-serif; }}
    main {{ max-width:1200px; margin:32px auto; background:var(--paper); padding:32px; border-radius:12px; box-shadow:0 8px 30px #16324f1a; }}
    h1 {{ color:var(--navy); margin:0 0 6px; font-size:28px; }}
    .meta {{ color:#52606d; margin-bottom:22px; }}
    .notice {{ border-left:5px solid #d19a00; background:#fff8e3; padding:12px 14px; margin:18px 0; }}
    .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin:24px 0; }}
    .card {{ border:1px solid var(--line); border-radius:8px; padding:14px; }}
    .card strong {{ display:block; color:var(--navy); font-size:26px; }}
    .card span {{ color:#52606d; font-size:12px; text-transform:uppercase; letter-spacing:.05em; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th {{ background:var(--navy); color:#fff; text-align:left; padding:10px; }}
    td {{ border-bottom:1px solid var(--line); padding:10px; vertical-align:top; }}
    tbody tr:hover {{ background:#f8fafc; }}
    code {{ font-family:Consolas,monospace; }}
    .badge {{ display:inline-block; border-radius:999px; padding:3px 9px; font-weight:bold; font-size:11px; }}
    .high {{ color:#fff; background:#a51d2d; }} .medium {{ color:#4f3100; background:#ffd166; }}
    .low {{ color:#113b5c; background:#a9d6e5; }} .clear {{ color:#174d2a; background:#b7e4c7; }}
    .not-queried,.error {{ color:#3d4650; background:#e1e5ea; }}
    footer {{ margin-top:24px; color:#65727e; font-size:12px; }}
    @media (max-width:800px) {{ main {{ margin:0; border-radius:0; padding:18px; }} table {{ display:block; overflow-x:auto; }} }}
  </style>
</head>
<body><main>
  <h1>Network Threat-Intelligence Triage Report</h1>
  <div class="meta">Generated {html.escape(generated)} | Mode: {html.escape(mode_label)}</div>
  <div class="notice"><strong>Evidence notice:</strong> {html.escape(notice)}</div>
  <section class="cards">
    <div class="card"><strong>{statistics.total_connections}</strong><span>Connections</span></div>
    <div class="card"><strong>{statistics.unique_remote_addresses}</strong><span>Unique IPs</span></div>
    <div class="card"><strong>{statistics.high_findings}</strong><span>High risk</span></div>
    <div class="card"><strong>{statistics.medium_findings}</strong><span>Medium risk</span></div>
    <div class="card"><strong>{statistics.query_errors}</strong><span>Query errors</span></div>
  </section>
  <h2>Prioritized findings</h2>
  <table>
    <thead><tr><th>Risk</th><th>Score</th><th>Remote endpoint</th><th>Process</th><th>Lookup</th><th>Reports</th><th>Analyst action</th></tr></thead>
    <tbody>{_html_table_rows(findings)}</tbody>
  </table>
  <footer>Generated by the Network Threat Triage Toolkit. Validate reputation data against host, user and business context before containment.</footer>
</main></body></html>"""
    with output_path.open("w", encoding="utf-8") as handle:
        handle.write(document)


def display_terminal_summary(
    findings: list[dict[str, Any]], statistics: RunStatistics, output_dir: Path, offline: bool
) -> None:
    print("\n=== NETWORK THREAT TRIAGE SUMMARY ===")
    print(f"Mode:                 {'OFFLINE SIMULATION' if offline else 'LIVE API'}")
    print(f"Connections analysed: {statistics.total_connections}")
    print(f"Unique remote IPs:    {statistics.unique_remote_addresses}")
    print(f"High / Medium / Low:  {statistics.high_findings} / {statistics.medium_findings} / {statistics.low_findings}")
    print("\nTop findings:")
    for finding in findings[:5]:
        score = finding.get("abuse_confidence_score")
        score_text = "N/A" if score is None else str(score)
        print(
            f"  [{finding.get('risk_level', 'ERROR'):<11}] "
            f"score={score_text:<3} "
            f"{finding.get('remote_address', '')}:{finding.get('remote_port', '')} "
            f"process={finding.get('process_name', '')}"
        )
    print(f"\nReports written to: {output_dir.resolve()}")


def run(args: argparse.Namespace) -> int:
    output_dir = args.output_dir.resolve()
    configure_logging(output_dir, args.verbose)
    LOGGER.info("Starting network threat-intelligence triage")

    settings = load_settings(args.config.resolve())
    input_path = args.input.resolve()
    offline_path = (
        args.offline_database.resolve() if args.offline_database else settings.offline_database
    )
    connections = read_connections(input_path)
    statistics = RunStatistics(total_connections=len(connections))

    addresses = [row.get("remote_address", "") for row in connections]
    intelligence = collect_intelligence(
        addresses, settings, args.offline, offline_path, statistics
    )
    findings = enrich_connections(connections, intelligence, settings, statistics)

    write_csv_report(findings, output_dir / "analyst_report.csv")
    write_json_report(
        findings,
        statistics,
        settings,
        args.offline,
        input_path,
        output_dir / "analyst_report.json",
    )
    write_html_report(findings, statistics, args.offline, output_dir / "analyst_report.html")
    display_terminal_summary(findings, statistics, output_dir, args.offline)
    LOGGER.info("Triage completed successfully")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_arguments(argv)
    try:
        return run(args)
    except (ConfigurationError, FileNotFoundError, ValueError, OSError) as exc:
        if LOGGER.handlers:
            LOGGER.error("Fatal error: %s", exc)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        if LOGGER.handlers:
            LOGGER.warning("Interrupted by user")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
