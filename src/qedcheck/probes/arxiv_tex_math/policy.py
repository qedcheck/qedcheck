import csv
from hashlib import sha256
import json
from pathlib import PurePosixPath

from ...core.schema import EvidenceAtom, ForensicTier, FormalObligation, ProbeResult, SealedCorpus
from .bib_arxiv_hygiene import scan_bib_and_arxiv_hygiene
from .citation_checks import _is_meta_json, scan_citations
from .code_ast_checks import scan_python_eval_ast
from .rate_grim_checks import scan_rate_grim_inconsistencies
from .regression_grimmer_checks import scan_regression_and_grimmer
from .table_stats_checks import scan_table_and_stats
from .tex_checks import (
    scan_dbm_addition_discrepancy,
    scan_divergent_hyp2f1,
    scan_duplicate_vector_files,
    scan_empty_interval_bounds,
    scan_literal_zero_denominator,
    scan_claims_json,
)


def _is_claims_json(rel_path: str) -> bool:
    name = PurePosixPath(rel_path).name.casefold()
    return name == "claims.json" or name.endswith("_claims.json")


def _obstacle(rel_path: str, exc: Exception) -> EvidenceAtom:
    identity = sha256((rel_path + type(exc).__name__ + str(exc)).encode("utf-8")).hexdigest()[:20]
    return EvidenceAtom(
        atom_id="obs-" + identity,
        atom_kind="PROBE_ENVIRONMENT_OBSTACLE",
        tier=ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE,
        metrics={"artifact": rel_path, "error": type(exc).__name__},
        basis="fact",
        payload={"error": str(exc)},
    )


def _scan_tex_file(rel_path: str, raw_bytes: bytes, counts: dict[str, int] | None = None) -> tuple[list[EvidenceAtom], list[FormalObligation]]:
    dbm_atoms, dbm_obs = scan_dbm_addition_discrepancy(rel_path, raw_bytes)
    iv_atoms, iv_obs = scan_empty_interval_bounds(rel_path, raw_bytes)
    zden_atoms = scan_literal_zero_denominator(rel_path, raw_bytes)
    hyp_atoms = scan_divergent_hyp2f1(rel_path, raw_bytes)
    ts_atoms, ts_obs = scan_table_and_stats({rel_path: raw_bytes}, counts=counts)
    return [*dbm_atoms, *iv_atoms, *zden_atoms, *hyp_atoms, *ts_atoms], [*dbm_obs, *iv_obs, *ts_obs]


class ArxivTexMathProbePack:
    pack_id = "arxiv_tex_math"

    def probe(self, corpus: SealedCorpus) -> ProbeResult:
        if not corpus.artifacts:
            return ProbeResult(self.pack_id, metadata={"tier": ForensicTier.T0_NO_DATA_OR_EMPTY.value})

        atoms: list[EvidenceAtom] = []
        obligations: list[FormalObligation] = []
        scanned_tex_files: list[str] = []
        scanned_claim_files: list[str] = []
        scanned_bib_files: list[str] = []
        scanned_csv_files: list[str] = []
        scanned_meta_files: list[str] = []
        scanned_py_files: list[str] = []
        vector_count = 0
        stat_counts: dict[str, int] = {
            "statcheck_unadjusted_evaluated": 0,
            "statcheck_adjusted_evaluated": 0,
            "table_n_pct_cells_evaluated": 0,
        }

        for rel_path in sorted(corpus.artifacts):
            raw_bytes = corpus.artifacts[rel_path]
            lower = rel_path.casefold()
            if lower.endswith((".tex", ".csv")):
                is_tex = lower.endswith(".tex")
                (scanned_tex_files if is_tex else scanned_csv_files).append(rel_path)
                try:
                    file_atoms, file_obs = (
                        _scan_tex_file(rel_path, raw_bytes, counts=stat_counts)
                        if is_tex else scan_table_and_stats({rel_path: raw_bytes}, counts=stat_counts)
                    )
                    rg_atoms, rg_obs = scan_regression_and_grimmer({rel_path: raw_bytes})
                    rate_atoms = scan_rate_grim_inconsistencies(rel_path, raw_bytes)
                except (UnicodeDecodeError, ValueError, csv.Error) as exc:
                    atoms.append(_obstacle(rel_path, exc))
                else:
                    atoms.extend((*file_atoms, *rg_atoms, *rate_atoms))
                    obligations.extend((*file_obs, *rg_obs))
            elif lower.endswith(".py"):
                scanned_py_files.append(rel_path)
                try:
                    atoms.extend(scan_python_eval_ast(rel_path, raw_bytes))
                except (UnicodeDecodeError, SyntaxError, ValueError) as exc:
                    atoms.append(_obstacle(rel_path, exc))
            elif lower.endswith(".bib"):
                scanned_bib_files.append(rel_path)
            elif _is_meta_json(rel_path):
                scanned_meta_files.append(rel_path)
            elif _is_claims_json(rel_path):
                scanned_claim_files.append(rel_path)
                try:
                    claim_atoms, claim_obs = scan_claims_json(rel_path, corpus.artifacts)
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                    atoms.append(_obstacle(rel_path, exc))
                else:
                    atoms.extend(claim_atoms)
                    obligations.extend(claim_obs)
            elif lower.endswith((".eps", ".pdf")):
                vector_count += 1

        if (not scanned_tex_files and not scanned_claim_files and not scanned_bib_files
                and not scanned_csv_files and not scanned_meta_files and not scanned_py_files and vector_count < 2):
            return ProbeResult(
                self.pack_id,
                metadata={"tier": ForensicTier.T0_NO_DATA_OR_EMPTY.value, "scanned_tex_files": []},
            )

        atoms.extend(scan_citations(corpus.artifacts))
        atoms.extend(scan_bib_and_arxiv_hygiene(corpus.artifacts))
        atoms.extend(scan_duplicate_vector_files(corpus.artifacts))

        if any(a.tier == ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY for a in atoms):
            tier = ForensicTier.T5_NUMERIC_OR_STRUCTURAL_DISCREPANCY.value
        elif any(a.tier == ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE for a in atoms):
            tier = ForensicTier.T4_UNRESOLVED_OR_ENVIRONMENT_OBSTACLE.value
        else:
            tier = ForensicTier.T1_NO_OBSERVABLE_ANOMALY.value

        return ProbeResult(
            self.pack_id,
            atoms=tuple(atoms),
            obligations=tuple(obligations),
            metadata={
                "tier": tier,
                "scanned_tex_files": scanned_tex_files,
                "scanned_claim_files": scanned_claim_files,
                "scanned_bib_files": scanned_bib_files,
                "scanned_csv_files": scanned_csv_files,
                "scanned_meta_files": scanned_meta_files,
                "scanned_py_files": scanned_py_files,
                "vector_file_count": vector_count,
                "finding_count": len(atoms),
                "obligation_count": len(obligations),
                **stat_counts,
            },
        )
