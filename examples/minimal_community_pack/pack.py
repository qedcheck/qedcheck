from fractions import Fraction
from hashlib import sha256
import re
from qedcheck import (EvidenceAtom, ForensicTier, FormalObligation, ProbeResult,
                           SealedCorpus, SourceLocator, canonical_json, certify_and_verify, ingest)
from qedcheck.core.extractors import extract_token

_EXTS = (".py", ".md", ".txt")
_ASSIGN_RE = re.compile(
    r"\b(?P<key>lower_bound|upper_bound|reported_min|reported_max)"
    r"\s*[:=]\s*(?P<val>-?\d+(?:\.\d+)?)(?![A-Za-z0-9_.])")
_PAIRS = (("lower_bound", "upper_bound"), ("reported_min", "reported_max"))
_T0, _T1 = ForensicTier.T0_NO_DATA_OR_EMPTY, ForensicTier.T1_NO_OBSERVABLE_ANOMALY
_T4, _T5 = ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE, ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY


def _loc(rel_path: str, raw: bytes, fsha: str, ln: int, start: int, end: int, tok: str, skey: str) -> SourceLocator:
    loc = SourceLocator(rel_path, rel_path, fsha, "code_line_v1", coord=f"L{ln}@{start}:{end}", series_key=skey, raw_token=tok)
    if extract_token(raw, loc) != tok:
        raise ValueError("E_CODE_LOCATOR_TOKEN_MISMATCH")
    return loc


class ExampleBoundPack:
    """Minimal reference ProbePack detecting inverted numeric bounds."""

    pack_id = "example_prob_bound"

    def supports_corpus(self, corpus: SealedCorpus) -> bool:
        return any(p.casefold().endswith(_EXTS) for p in corpus.artifacts)

    def probe(self, corpus: SealedCorpus) -> ProbeResult:
        if not corpus.artifacts:
            return ProbeResult(self.pack_id, metadata={"tier": _T0.value})
        atoms, obs, scanned = [], [], []
        for rel_path in sorted(corpus.artifacts):
            if not rel_path.casefold().endswith(_EXTS):
                continue
            scanned.append(rel_path)
            raw = corpus.artifacts[rel_path]
            try:
                lines = raw.decode("utf-8", errors="strict").splitlines()
            except UnicodeDecodeError as exc:
                aid = "obs-" + sha256(f"{rel_path}:{exc}".encode("utf-8")).hexdigest()[:16]
                atoms.append(EvidenceAtom(aid, "PROBE_ENVIRONMENT_OBSTACLE", _T4, metrics={"artifact": rel_path}, basis="fact", payload={"error": str(exc)}))
                continue
            fsha = sha256(raw).hexdigest()
            hits: dict[str, list[tuple[int, int, int, str]]] = {}
            for line_no, line in enumerate(lines, 1):
                for m in _ASSIGN_RE.finditer(line):
                    hits.setdefault(m.group("key"), []).append((line_no, m.start("val"), m.end("val"), m.group("val")))
            for lo_k, hi_k in _PAIRS:
                for (l1, s1, e1, lo_t), (l2, s2, e2, hi_t) in zip(hits.get(lo_k, ()), hits.get(hi_k, ())):
                    if Fraction(lo_t) <= Fraction(hi_t):
                        continue
                    cid = "bnd-" + sha256(f"{rel_path}\0{l1}:{s1}\0{l2}:{s2}".encode("utf-8")).hexdigest()[:16]
                    skey = f"{rel_path}:L{l1}-L{l2}:{lo_k}"
                    lo_loc = _loc(rel_path, raw, fsha, l1, s1, e1, lo_t, skey)
                    hi_loc = _loc(rel_path, raw, fsha, l2, s2, e2, hi_t, skey)
                    atoms.append(EvidenceAtom(cid, "DECLARED_BOUND_INVERSION", _T5, (lo_loc,), (hi_loc,),
                                              metrics={"lo": lo_t, "hi": hi_t, "lo_key": lo_k, "hi_key": hi_k},
                                              basis="fact", payload={"claim_id": cid, "family": "bound_gap", "rel_path": rel_path}))
                    obs.append(FormalObligation(f"{cid}:bound_gap", "bound_gap", skey, (lo_loc,), (hi_loc,),
                                                (lo_t,), (hi_t,), eps_str="0", claim_id=cid, comparability_status="ESTABLISHED"))
        if not scanned:
            return ProbeResult(self.pack_id, metadata={"tier": _T0.value})
        tier = _T5 if any(a.tier == _T5 for a in atoms) else (_T4 if atoms else _T1)
        return ProbeResult(self.pack_id, tuple(atoms), tuple(obs), metadata={"tier": tier.value, "scanned_files": scanned})


def sample_corpora() -> tuple[SealedCorpus, SealedCorpus]:
    return (ingest({"bounds.py": b"lower_bound = 0.85\nupper_bound = 0.50\n"}),
            ingest({"bounds.py": b"lower_bound = 0.25\nupper_bound = 0.75\n"}))


if __name__ == "__main__":
    pack, (pos, neg) = ExampleBoundPack(), sample_corpora()
    print(canonical_json({"positive": certify_and_verify(pos, pack.probe(pos)).to_dict(), "negative": pack.probe(neg).to_dict()}))
