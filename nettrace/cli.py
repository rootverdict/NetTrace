from __future__ import annotations

import argparse
import sys
from pathlib import Path

from scapy.error import Scapy_Exception

from nettrace.analysis.evidence import collect_evidence_packet_numbers
from nettrace.config import ConfigError, load_config
from nettrace.engine import analyze_pcap
from nettrace.parsers.pcap_loader import export_evidence_pcap, write_evidence_hash
from nettrace.report.html_report import render_html_report
from nettrace.report.json_export import export_json
from nettrace.report.markdown_report import build_markdown, default_output_path
from nettrace.report.pdf_report import render_pdf_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nettrace",
        description="NetTrace malware traffic analysis platform",
    )
    parser.add_argument("pcap", help="Path to the PCAP/PCAPNG file to analyze")
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help="Path to config.yaml (defaults to ./config.yaml if present; a value given here must exist)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="output",
        help="Output directory for reports",
    )
    parser.add_argument("--no-html", action="store_true", help="Skip HTML report")
    parser.add_argument("--no-pdf", action="store_true", help="Skip PDF report")
    parser.add_argument("--no-json", action="store_true", help="Skip JSON export")
    parser.add_argument("--no-md", action="store_true", help="Skip Markdown analyst findings")
    parser.add_argument(
        "--md-output",
        default=None,
        help="Markdown findings path. Defaults to findings/<sample>_FINDINGS.md",
    )
    parser.add_argument("--source", default="", help="Dataset/source label for Markdown findings")
    parser.add_argument("--source-url", default="", help="Dataset/source URL for Markdown findings")
    parser.add_argument(
        "--export-evidence-pcap",
        default=None,
        help="Export only finding evidence packets to a condensed PCAP file",
    )
    parser.add_argument("--ai", action="store_true", help="Enable AI threat intelligence layer")
    parser.add_argument("--ai-model", default=None, help="Override AI model (defaults to gemini-3.5-flash-lite)")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    pcap_path = Path(args.pcap)
    output_dir = Path(args.output)

    try:
        config_path = Path(args.config) if args.config is not None else Path("config.yaml")
        config = load_config(config_path, explicit=args.config is not None)
        if args.ai:
            config.setdefault("ai", {})["enabled"] = True
        if args.ai_model:
            config.setdefault("ai", {})["model"] = args.ai_model
    except (ConfigError, OSError) as exc:
        parser.error(f"configuration error: {exc}")
    try:
        report = analyze_pcap(pcap_path, config)
    except (FileNotFoundError, OSError, Scapy_Exception, EOFError) as exc:
        parser.error(f"analysis error: {exc}")

    try:
        output_dir.mkdir(parents=True, exist_ok=True)

        stem = pcap_path.stem
        if not args.no_json:
            export_json(report, output_dir / f"{stem}_findings.json")
        if not args.no_html:
            render_html_report(report, output_dir / f"{stem}_report.html")
        if not args.no_pdf:
            render_pdf_report(report, output_dir / f"{stem}_report.pdf")
        if not args.no_md:
            md_path = Path(args.md_output) if args.md_output else default_output_path(Path(f"{stem}_findings.json"))
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(
                build_markdown(report.to_dict(), source=args.source, source_url=args.source_url),
                encoding="utf-8",
            )
        if args.export_evidence_pcap:
            evidence_pcap_path = Path(args.export_evidence_pcap)
            target_packets = collect_evidence_packet_numbers(report.findings)
            written_count = export_evidence_pcap(pcap_path, evidence_pcap_path, target_packets)
            print(f"Evidence PCAP exported: {written_count} packets saved to {evidence_pcap_path.resolve()}")
            if written_count and evidence_pcap_path.exists():
                digests = write_evidence_hash(evidence_pcap_path, pcap_path)
                print(f"Evidence SHA-256: {digests['evidence_sha256']} (sidecar: {digests['sidecar']})")
    except (OSError, ValueError) as exc:
        parser.error(f"report output error: {exc}")

    print(f"Analysis complete: {len(report.findings)} findings")
    for warning in report.warnings:
        print(f"Warning: {warning}", file=sys.stderr)
    print(f"Output directory: {output_dir.resolve()}")
    if not args.no_md:
        print(f"Markdown findings: {md_path.resolve()}")


if __name__ == "__main__":  # pragma: no cover
    main()
