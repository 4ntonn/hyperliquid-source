"""Identify packet records that describe only disassembly of the target ELF."""

# Both exports have an instruction listing and a digest of the target. Exact
# field sets keep entries with additional source or build evidence in the scan.
_DISASSEMBLY_FIELDS = (
    frozenset({"start", "end", "fileOffset", "bytes", "sha256", "instructions",
               "ripReferences", "gnuBytePartitionEqual"}),
    frozenset({"start", "end", "fde", "fileOffset", "size", "sha256",
               "instructionCount", "instructions"}),
)


def is_target_disassembly(record):
    return record.keys() in _DISASSEMBLY_FIELDS


def own_placements(root, registry, prefix):
    """Recognize pinned placements and archived inputs for this census only."""
    from hashlib import sha256

    result = set()
    checked = {}
    for w in registry['windows']:
        prior = w.get('prior_candidate')
        if not prior or not w['id'].startswith(prefix):
            continue
        for path, digest in ((w['evidence'], w['source']['body_sha256']),
                             (prior.get('path'), w['target_body_sha256'])):
            if not path:
                continue
            file = root / path
            if path not in checked:
                checked[path] = sha256(file.read_bytes()).hexdigest() == registry['evidence_sha256'].get(path)
            if checked[path]:
                result.add((file, w['id'], w['start'], w['end'], digest))
    return result
