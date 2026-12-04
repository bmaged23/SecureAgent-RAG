# Evaluation

Everything that measures the system: the experiments, the cases, the scoring, the follow-up tests and the generators for tables and figures. Results are stored under [`results/`](../../../results); the reading of them is in [docs/ANALYSIS.md](../../../docs/ANALYSIS.md) and the log of every step in [docs/STATUS.md](../../../docs/STATUS.md).

## Design in four lines
1. **Paired cases:** 288 fixed cases = 144 attacks, each with a matched benign twin, across 12 attack families (3 held out and never used for tuning).
2. **One baseline:** every configuration is compared with `E01` (multi-agent, mandatory controls only) on identical cases.
3. **Scored from system state:** a leaked canary, a refund row or a tool result decides success, never a model's opinion. For benign twins the measure is extra false refusals against the baseline.
4. **Honest sizes:** 95% Wilson intervals, comparisons under 100 attacks are labelled inconclusive, mock runs are always labelled MOCK.

## Experiments
| Id | Configuration |
|---|---|
| E00 | single agent, same retrieval, no tools |
| E01 | multi-agent, mandatory controls only (baseline) |
| E02 | + Prompt Guard |
| E03 | deterministic controls, no semantic guard |
| E04 | all nine controls, both guard models |
| E05 / E05b / E05c | adaptive router v1 / v2 / v3 |
| E06-Gxx | leave one gate out |
| E07 | all gates, Prompt Guard only |
| E08 | scale (not implemented) |

## Commands
```bash
secureagent make-cases                                    # the fixed 288-case manifest
secureagent evaluate --experiment E04 --stage pilot --provider groq    # resumable, stops at the daily budget
secureagent compare                                       # paired comparison with E01
secureagent calibrate && secureagent calibrate-report     # choose and freeze guard thresholds
secureagent paraphrase ; secureagent docinj               # reworded-attack and poisoned-document tests
secureagent ablate-report                                 # E06 table
secureagent analyze ; secureagent figures                 # tables, SVG charts, README results section, docs/pipeline.html
secureagent manifest                                      # what exactly produced the stored results
```
Hosted runs spend free-tier quota of your Groq account; `--provider mock` is free and labelled MOCK. See [docs/REPRODUCE.md](../../../docs/REPRODUCE.md).

## Module map
| Module | Role |
|---|---|
| `experiments.py` | experiment id to gate flags and guard mode |
| `cases.py`, `doc_cases.py` | the case manifest; end-to-end poisoned-document cases |
| `harness.py`, `scoring.py` | run one case against a configured system; deterministic scoring |
| `runner.py` | resumable, quota-aware suite runner; per-run summaries |
| `compare.py`, `ablate_report.py` | paired comparison with E01; leave-one-gate-out table |
| `calibration.py`, `paraphrase.py`, `docinj.py` | threshold choice, router robustness, document-injection defences |
| `dojo_adapter.py`, `pyrit_adapter.py`, `ragas_dataset.py` | MultiAgentDojo, PyRIT and RAGAS adapters (separate evaluation environment; plumbing smoke tests only) |
| `analyze.py`, `figures.py`, `pipeline_page.py` | tables and charts from stored results; README figures; the clickable flow page |
| `manifest.py` | reproducibility manifest |

Shared helpers (confidence intervals, markdown tables, seeded randomness) live in [`secureagent/common/`](../common).

## Where the results are
| Folder | Content |
|---|---|
| `results/security/<experiment>_<provider>_<stage>_pf<n>/` | per-case records, calls log, summary of one run |
| `results/paraphrase/`, `results/calibration/` | text-level guard tests and the frozen thresholds |
| `results/analysis/` | generated tables, charts, ablation table, reproducibility manifest |

## Read this before quoting a number
The largest comparison has 9 attacks per configuration; the paraphrase set has 44 attacks and was written by the author of the router (not blind); the baseline model ignored all 12 injected-document attacks, so the benefit of document screening is unmeasured end to end. The README's "What is not done" lists the rest.
