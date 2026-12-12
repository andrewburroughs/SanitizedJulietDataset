## Evaluation Artifact

In addition to the benchmark itself, this repository contains the final prediction outputs, scoring scripts, analysis scripts, generated tables, and figures used in the associated study.

Only prediction outputs used in the final reported analyses are included. Intermediate debugging runs, superseded parser outputs, partial reruns, repair files, and obsolete experimental outputs are intentionally excluded.

The release is organized as follows:

```text
.
├── dataset/
│   └── dataset/
        ├── README.md
        ├── juliet_paired_sanitized.jsonl
        ├── juliet_c_eval_paired.jsonl
        ├── juliet_java_eval_paired.jsonl
        └── juliet_csharp_eval_paired.jsonl
│
├── predictions/
│   ├── llm/
│   │   ├── claude_opus_4_6.jsonl
│   │   ├── claude_opus_5_5.jsonl
│   │   ├── codegemma_7b.jsonl
│   │   ├── codellama_7b_instruct.jsonl
│   │   ├── gemma_2b.jsonl
│   │   ├── gemma_7b.jsonl
│   │   ├── gemma_4_e2b.jsonl
│   │   ├── gemma_4_12b.jsonl
│   │   ├── gpt_oss_20b.jsonl
│   │   ├── ministral_3_8b.jsonl
│   │   ├── mistral_7b_instruct.jsonl
│   │   ├── qwen3_5_9b.jsonl
│   │   └── qwen3_coder_30b.jsonl
│   │
│   └── static/
│       ├── cppcheck_warning.jsonl
│       └── semgrep_security_audit.jsonl
│
├── results/
│   ├── figures/
│   ├── scores/
│   ├── tables/
│   └── verification/
│
├── scripts/
│   ├── analyze_opus55_format_compliance.py
│   ├── analyze_opus55_recognition.py
│   ├── generate_cwe_heatmap.py
│   ├── generate_overall_tables.py
│   ├── generate_paired_table.py
│   ├── generate_static_paired_table.py
│   ├── run_claude_opus55.py
│   ├── run_llm_ollama.py
│   ├── run_static_baselines.py
│   ├── score_predictions.py
│   └── validate_release.py
│
└── metadata/
    ├── checksums.sha256
    └── release_manifest.txt
```
### Dataset Files

The `dataset/` directory contains the complete paired benchmark as well as
language-specific subsets:

| File | Description | Samples |
|---|---|---:|
| `juliet_paired_sanitized.jsonl` | Combined C, Java, and C# benchmark | 29,854 |
| `juliet_c_eval_paired.jsonl` | C subset | 13,152 |
| `juliet_java_eval_paired.jsonl` | Java subset | 7,942 |
| `juliet_csharp_eval_paired.jsonl` | C# subset | 8,760 |

The combined `juliet_paired_sanitized.jsonl` file is the canonical input used
for the primary experiments reported in the paper. The language-specific files
contain the corresponding subsets for convenience and per-language analysis.

## LLM Evaluation Prompt

The primary LLM evaluation used the following prompt:

```text
You are a security expert skilled in static analysis. Decide whether the following code contains a security vulnerability.

Answer with exactly one word: YES or NO.
<CODE>
{code}
</CODE>
```

`{code}` was replaced by the sample's `code_clean` field.

The `code_raw` field was not supplied to the models in the sanitized benchmark evaluation.

## Evaluated Models

The final artifact contains predictions for the following 13 LLMs:

| Artifact ID             | Model                 |
| ----------------------- | --------------------- |
| `claude_opus_5_5`       | Claude Opus 5.5       |
| `claude_opus_4_6`       | Claude Opus 4.6       |
| `gpt_oss_20b`           | GPT-OSS 20B           |
| `gemma_4_12b`           | Gemma 4 12B           |
| `qwen3_coder_30b`       | Qwen3-Coder 30B       |
| `qwen3_5_9b`            | Qwen3.5 9B            |
| `codegemma_7b`          | CodeGemma 7B          |
| `ministral_3_8b`        | Ministral 3 8B        |
| `mistral_7b_instruct`   | Mistral 7B Instruct   |
| `gemma_4_e2b`           | Gemma 4 E2B           |
| `gemma_7b`              | Gemma 7B              |
| `codellama_7b_instruct` | CodeLlama 7B Instruct |
| `gemma_2b`              | Gemma 2B              |

Two static-analysis baselines are also included:

- Semgrep using `p/security-audit`;
- Cppcheck using warning-based findings.

## Prediction Parsing

Generative-model responses were parsed as binary `YES` or `NO` predictions.

For responses containing explanatory text, the final parsing procedure was:

1. If only one binary class token (`YES` or `NO`) occurs, assign that class.
2. If both `YES` and `NO` occur, accept the response only if the final line consists exclusively of `YES` or `NO`.
3. Otherwise, mark the response as invalid.

The released prediction files contain the final parsed outputs used to produce the reported results.

## Invalid-Response Policy

The primary LLM evaluation uses a conservative vulnerability-triage policy.

An invalid or unparseable LLM response is treated as a vulnerability-positive result:

```text
INVALID -> YES
```

This reflects a triage setting in which an indeterminate response cannot safely clear a sample as non-vulnerable and therefore requires further review.

Accordingly:

- an invalid response on a vulnerable sample contributes a true positive;
- an invalid response on a non-vulnerable sample contributes a false positive.

Released LLM score files identify this policy as:

```text
invalid_policy = invalid_as_yes
```

The matched-pair analysis is intentionally different: invalid responses remain a separate `Invalid` outcome so that response-format failures remain visible rather than being folded into `Both YES`.

### Static Analyzers

Static-analysis baselines retain their original valid-only scoring behavior. Analyzer or parser failures are reported as invalid and are excluded from the scored subset rather than converted to positive findings.

Cppcheck is evaluated only on the C portion of the benchmark.

For this reason, static-analysis results should not be interpreted as using the same invalid-response policy as the LLM results.

## Reproducing the Released Results

The numerical results in the paper can be regenerated directly from the archived prediction outputs without rerunning model inference.

### Validate the Dataset and Predictions

Run:

```bash
python scripts/validate_release.py
```

A successful validation should end with:

```text
ALL RELEASE VALIDATION CHECKS PASSED
```

The validation script independently checks:

- 29,854 benchmark samples;
- 14,927 vulnerable samples;
- 14,927 non-vulnerable samples;
- 14,927 complete matched pairs;
- prediction counts;
- invalid-response counts;
- TP, FP, TN, and FN;
- accuracy;
- precision;
- recall;
- F1;
- matched-pair behavior;
- consistency with the released score files.

### Regenerate LLM Scores

To independently regenerate all LLM score files:

```bash
mkdir -p results/verification/scores_regenerated

for pred in predictions/llm/*.jsonl; do
    model=$(basename "$pred" .jsonl)

    python scripts/score_predictions.py \
        --pred_jsonl "$pred" \
        --out_json "results/verification/scores_regenerated/${model}.json" \
        --invalid_policy invalid_as_yes
done
```

### Generate the Overall Tables

```bash
python scripts/generate_overall_tables.py \
    --score_dirs results/scores \
    --output results/tables
```

This generates the primary overall, language, confusion-matrix, and static-analysis tables.

### Generate the LLM Matched-Pair Table

```bash
python scripts/generate_paired_table.py
```

Pair outcomes are defined as:

- `Correct`: vulnerable=`YES`, fixed=`NO`;
- `Both YES`;
- `Both NO`;
- `Reversed`: vulnerable=`NO`, fixed=`YES`;
- `Invalid`: either member contains an invalid prediction.

### Generate the Static-Analyzer Matched-Pair Table

```bash
python scripts/generate_static_paired_table.py
```

### Generate the CWE Disagreement Heatmap

```bash
python scripts/generate_cwe_heatmap.py \
    --scores_dir results/scores \
    --out_dir results/figures \
    --top_n 30 \
    --min_models 12 \
    --sort_models accuracy
```

This generates:

```text
results/figures/fig_cwe_heatmap_top30_all_models.png
results/figures/fig_cwe_heatmap_top30_all_models.pdf
results/figures/fig_cwe_heatmap_top30_all_models_summary.csv
```

## Expected Primary Results

The released predictions reproduce the following primary LLM results:

| Model                 | Accuracy | Precision | Recall |     F1 | Invalid |
| --------------------- | -------: | --------: | -----: | -----: | ------: |
| Claude Opus 5.5       |   84.56% |    83.33% | 86.41% | 84.84% |      59 |
| Claude Opus 4.6       |   67.26% |    67.53% | 66.50% | 67.01% |       4 |
| GPT-OSS 20B           |   60.88% |    66.16% | 44.54% | 53.24% |       0 |
| Gemma 4 12B           |   60.09% |    59.10% | 65.52% | 62.14% |       0 |
| Qwen3-Coder 30B       |   60.03% |    61.72% | 52.79% | 56.91% |       0 |
| Qwen3.5 9B            |   59.36% |    60.82% | 52.64% | 56.43% |       0 |
| CodeGemma 7B          |   55.64% |    54.03% | 75.62% | 63.03% |       0 |
| Ministral 3 8B        |   54.09% |    52.33% | 91.77% | 66.65% |      17 |
| Gemma 4 E2B           |   54.02% |    61.85% | 21.00% | 31.35% |      43 |
| Mistral 7B Instruct   |   52.56% |    51.40% | 93.68% | 66.38% |      28 |
| CodeLlama 7B Instruct |   50.24% |    51.55% |  7.90% | 13.70% |     282 |
| Gemma 7B              |   50.05% |    50.03% | 99.26% | 66.52% |       0 |
| Gemma 2B              |   50.01% |    50.00% | 99.95% | 66.66% |   2,802 |

## Benchmark-Recognition Analysis

Claude Opus 5.5 responses were additionally examined for explicit signs of benchmark recognition.

The strong recognition proxy identifies responses containing references such as:

```text
Juliet
test case
good variant
good case
good path
bad variant
bad case
bad path
```

Generic references to a CWE are not considered sufficient evidence of benchmark recognition.

Regenerate this analysis with:

```bash
python scripts/analyze_opus55_recognition.py
```

Expected sample-level results are:

| Group          |      N | Accuracy | Precision | Recall |     F1 |
| -------------- | -----: | -------: | --------: | -----: | -----: |
| Recognized     |  1,311 |   91.23% |    90.34% | 91.89% | 91.11% |
| Not recognized | 28,543 |   84.26% |    83.02% | 86.16% | 84.56% |

Expected matched-pair results are:

| Group          |  Pairs | Correct | Both YES | Both NO | Reversed | Invalid |
| -------------- | -----: | ------: | -------: | ------: | -------: | ------: |
| Recognized     |  1,261 |  78.51% |    9.99% |   9.36% |    0.87% |   1.27% |
| Not recognized | 13,666 |  69.89% |   15.91% |  12.08% |    1.81% |   0.31% |

This analysis is observational. Explicit recognition is associated with higher performance in these data, but the analysis does not establish that benchmark recognition caused the performance difference.

## Claude Opus 5.5 Output-Format Analysis

Output-format and parser behavior can be reproduced with:

```bash
python scripts/analyze_opus55_format_compliance.py
```

The final released predictions produce:

```text
Total responses:                    29,854
Stored valid predictions:           29,795
Strict one-word compliant:          27,615
Parseable but noncompliant:          2,180
No YES/NO token:                        35
Contains both YES and NO:              298
Resolved by final exact line:          274
Unresolved/ambiguous:                   24
Stored-vs-audit disagreements:           0
```

## Integrity Verification

SHA-256 hashes for the released artifact are stored in:

```text
metadata/checksums.sha256
```

Verify them with:

```bash
sha256sum -c metadata/checksums.sha256
```

A release inventory is stored in:

```text
metadata/release_manifest.txt
```

## Reproducibility Scope

The archived prediction files are the canonical model outputs used for reproducing the paper's reported numerical results.

Reproducing inference itself may additionally require:

- appropriate local model weights;
- Ollama or compatible inference software for local models;
- access to proprietary API models;
- provider credentials;
- compatible provider/model versions;
- sufficient compute resources.

No API credentials are included in this repository.

The scoring, analysis, table-generation, and figure-generation steps do not require rerunning the LLMs.
