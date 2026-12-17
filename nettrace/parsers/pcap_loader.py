from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterable, Set

from scapy.all import PcapReader, PcapWriter


def iter_packets(path: Path):
    """Yield packets from a PCAP/PCAPNG file one at a time.

    Streaming via ``PcapReader`` keeps memory bounded on large captures -- the
    whole file is never loaded at once. Raises ``FileNotFoundError`` if the path
    does not exist so the CLI can report it as an analysis error.
    """
    if not path.exists():
        raise FileNotFoundError(f"PCAP not found: {path}")
    with PcapReader(str(path)) as reader:
        for packet in reader:
            yield packet


def export_evidence_pcap(
    input_pcap: Path,
    output_pcap: Path,
    packet_numbers: Iterable[int],
) -> int:
    """Extract and write only specified 1-based packet numbers to a new PCAP file.

    Returns the count of packets successfully written.
    """
    targets: Set[int] = {n for n in packet_numbers if n > 0}
    if not targets:
        return 0

    output_pcap.parent.mkdir(parents=True, exist_ok=True)
    written = 0

    with PcapReader(str(input_pcap)) as reader:
        with PcapWriter(str(output_pcap), sync=True) as writer:
            for index, packet in enumerate(reader, start=1):
                if index in targets:
                    writer.write(packet)
                    written += 1
                    if written >= len(targets):
                        break

    return written


def sha256_file(path: Path, chunk_size: int = 65536) -> str:
    """Return the SHA-256 hex digest of a file, read in chunks."""
    hasher = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def write_evidence_hash(evidence_pcap: Path, source_pcap: Path | None = None) -> dict[str, str]:
    """Hash an exported evidence PCAP and write a ``<file>.sha256`` sidecar.

    The sidecar uses ``sha256sum`` format so it can be re-verified with
    ``sha256sum -c`` (Linux) or by comparing against ``Get-FileHash`` (Windows).
    The source capture's hash is recorded too, tying the evidence slice back to
    the exact capture it was cut from.
    """
    digests = {"evidence_sha256": sha256_file(evidence_pcap)}
    lines = [f"{digests['evidence_sha256']}  {evidence_pcap.name}"]
    if source_pcap is not None and source_pcap.exists():
        digests["source_sha256"] = sha256_file(source_pcap)
        lines.append(f"# source capture: {source_pcap.name} sha256={digests['source_sha256']}")
    sidecar = evidence_pcap.with_name(evidence_pcap.name + ".sha256")
    sidecar.write_text("\n".join(lines) + "\n", encoding="utf-8")
    digests["sidecar"] = str(sidecar)
    return digests

