# AEGIS Report — ULB Credit Card Fraud Dataset (full-dataset analysis)

> **Real anonymised data, not simulated.** Every number below was computed by AEGIS from all **284,807** rows of the ULB / Worldline credit-card fraud dataset. The AEGIS app itself loads an enriched 4,000-row sample for interactivity (see “Sample used in the app”); this report is the full-data ground truth.

## Source, licence and verification

- **Dataset:** Credit Card Fraud Detection — Machine Learning Group, Université Libre de Bruxelles (ULB), with Worldline. 284,807 anonymised European card transactions over two days in September 2013; 492 labelled fraud.
- **Listing:** https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud
- **Licence:** DbCL-1.0 (Database Contents License), per the Kaggle listing. Attribution: Machine Learning Group – ULB / Worldline.
- **File used:** `creditcard.csv` from the TensorFlow mirror, https://storage.googleapis.com/download.tensorflow.org/data/creditcard.csv
- **SHA-256 (verified before analysis):** `76274b691b16a6c49d3f159c883398e03ccd6d1ee12d9d8ee38f4b4b98551a89`
- **Columns:** `Time` (seconds elapsed from the first transaction), `V1`–`V28` (PCA-anonymised features — their real-world meaning is not disclosed), `Amount` (euros), `Class` (1 = fraud, 0 = legitimate).
- **Cross-check:** row count, fraud count, total value, fraud value and maximum amount were recomputed with a second, independent code path (Python `csv` module vs pandas) and matched exactly: 284,807 rows, 492 fraud, €25,162,590.01 total, €60,127.97 fraud, max €25,691.16.

## Headline findings

| Metric | Value |
|---|---:|
| Transactions | 284,807 |
| Labelled fraud | 492 (**0.173%**) |
| Legitimate | 284,315 |
| Total value | €25,162,590.01 |
| Fraud value | €60,127.97 (0.239% of value) |
| Elapsed window | 0 – 172,792 s (≈48.0 hours, two days) |
| Day 1 (elapsed) | 144,786 tx, 281 fraud (0.194%) |
| Day 2 (elapsed) | 140,021 tx, 211 fraud (0.151%) |
| Missing values | 0 |
| Exact duplicate rows | 1,081 (kept — they are part of the published dataset) |
| Zero-amount rows | 1,825 (27 of them labelled fraud) |

## Amount distribution by class

Fraud is **not** simply “big amounts”: the median fraud (€9.25) is *smaller* than the median legitimate transaction (€22.00), consistent with card-testing behaviour, while the fraud mean is pulled up by a long tail.

| Class | n | Mean | Median | p90 | p99 | Max | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| Legitimate | 284,315 | €88.29 | €22.00 | €202.72 | €1,016.97 | €25,691.16 | €25,102,462.04 |
| Fraud | 492 | €122.21 | €9.25 | €346.75 | €1,357.43 | €2,125.87 | €60,127.97 |
| All | 284,807 | €88.35 | €22.00 | €203.00 | €1,017.97 | €25,691.16 | €25,162,590.01 |

## Fraud rate by amount band

| Amount band | Transactions | Fraud | Fraud rate |
|---|---:|---:|---:|
| €0 – €1 | 30,492 | 181 | 0.594% |
| €1 – €10 | 69,772 | 68 | 0.097% |
| €10 – €50 | 90,781 | 57 | 0.063% |
| €50 – €100 | 37,254 | 56 | 0.150% |
| €100 – €500 | 47,366 | 95 | 0.201% |
| €500 – €1000 | 6,202 | 26 | 0.419% |
| €1000 – + | 2,940 | 9 | 0.306% |

Micro-amounts (≤ €1) carry the highest fraud rate (0.594% — card testing), followed by €500–€1,000 (0.419%). Everyday €10–€50 spending is the safest band (0.063%).

## Fraud by elapsed-time hour

`Time` is seconds since the first transaction, so “hour” below is **elapsed-time hour** (`Time mod 86400`), not a verified local clock time — the exact clock start is not published. Low-volume elapsed hours 02:00 (1.713%) and 04:00 (1.041%) show sharply elevated fraud rates.

| Elapsed hour | Transactions | Fraud | Fraud rate |
|---|---:|---:|---:|
| 00:00 | 7,695 | 6 | 0.078% |
| 01:00 | 4,220 | 10 | 0.237% |
| 02:00 | 3,328 | 57 | 1.713% |
| 03:00 | 3,492 | 17 | 0.487% |
| 04:00 | 2,209 | 23 | 1.041% |
| 05:00 | 2,990 | 11 | 0.368% |
| 06:00 | 4,101 | 9 | 0.219% |
| 07:00 | 7,243 | 23 | 0.318% |
| 08:00 | 10,276 | 9 | 0.088% |
| 09:00 | 15,838 | 16 | 0.101% |
| 10:00 | 16,598 | 8 | 0.048% |
| 11:00 | 16,856 | 53 | 0.314% |
| 12:00 | 15,420 | 17 | 0.110% |
| 13:00 | 15,365 | 17 | 0.111% |
| 14:00 | 16,570 | 23 | 0.139% |
| 15:00 | 16,461 | 26 | 0.158% |
| 16:00 | 16,453 | 22 | 0.134% |
| 17:00 | 16,166 | 29 | 0.179% |
| 18:00 | 17,039 | 33 | 0.194% |
| 19:00 | 15,649 | 19 | 0.121% |
| 20:00 | 16,756 | 18 | 0.107% |
| 21:00 | 17,703 | 16 | 0.090% |
| 22:00 | 15,441 | 9 | 0.058% |
| 23:00 | 10,938 | 21 | 0.192% |

## Which anonymised features separate fraud best?

Separation is measured as AUC (probability a random fraud row scores beyond a random legitimate row; 0.5 = useless, 1.0 = perfect). “Separation” folds AUC to ≥ 0.5 so direction does not matter. V14, V4, V12, V11 and V10 are the strongest signals — but because V1–V28 are PCA components, **nobody can say what real-world behaviour they represent**. Amount alone is weak (separation 0.558).

| Feature | Separation | AUC | Mean (fraud) | Mean (legit) |
|---|---:|---:|---:|---:|
| V14 | 0.9492 | 0.0508 | -6.972 | 0.012 |
| V4 | 0.9383 | 0.9383 | 4.542 | -0.008 |
| V12 | 0.9370 | 0.0630 | -6.259 | 0.011 |
| V11 | 0.9181 | 0.9181 | 3.8 | -0.007 |
| V10 | 0.9141 | 0.0859 | -5.677 | 0.01 |
| V3 | 0.9121 | 0.0879 | -7.033 | 0.012 |
| V2 | 0.8550 | 0.8550 | 3.624 | -0.006 |
| V16 | 0.8471 | 0.1529 | -4.14 | 0.007 |
| V9 | 0.8441 | 0.1559 | -2.581 | 0.004 |
| V7 | 0.8358 | 0.1642 | -5.569 | 0.01 |

## AEGIS explainable scoring rule — evaluated on all 284,807 rows

The rule the app applies to dataset rows (0–100, factor-by-factor, no black box):

| Factor | Points |
|---|---:|
| Amount ≥ 10× median (€220) / ≥ 5× (€110) / ≥ 3× (€66) | +30 / +20 / +10 |
| Micro-amount ≤ €1 (card-testing pattern) / ≤ €5 | +30 / +10 |
| Odd elapsed hour (01:00–06:00 elapsed) | +20 |
| Round large amount (≥ €100 and multiple of €50) | +10 |
| Anonymised pattern V14 < −5 / V14 < −3 | +35 / +20 |
| Device / location / beneficiary | **Not in dataset — 0 points, shown as “Not in dataset”, never invented** |

Results against the true `Class` labels (mean score: fraud 51.0, legitimate 11.8):

| Threshold | Flagged | True fraud caught (TP) | False alarms (FP) | Missed fraud (FN) | Precision | Recall | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| OTP check ≥ 40 | 7,173 | 354 | 6,819 | 138 | 4.94% | 71.95% | 2.398% |
| Hold ≥ 70 | 111 | 75 | 36 | 417 | 67.57% | 15.24% | 0.013% |

For comparison, the same rule **without** the anonymised V14 factor (amount + elapsed-time only) catches only 85 fraud at ≥ 40 (precision 1.43%, recall 17.28%) and nothing at ≥ 70. Lesson: amount/time heuristics alone are weak on this data; the anonymised behavioural features carry most of the signal — which is exactly why real banks use models over rich features, and why this rule is a **teaching baseline, not a production model**. At 0.173% base rate, even a good rule produces many false alarms per true fraud at the OTP threshold; the Hold threshold trades recall (15.24%) for precision (67.57%).

## Sample used in the app (enrichment disclosed)

Loading 284,807 rows into a browser tab is wasteful, so the app embeds a deterministic enriched sample: **all 492 fraud rows + 3,508 legitimate rows** drawn with a fixed seed (Python `random_state=42`), sorted by elapsed time — **4,000 rows, 12.3% fraud vs 0.173% in the full data**. The app states this enrichment wherever sample counts appear and never presents the sample rate as the real rate. The same sample is published as `data/ulb-creditcard-sample.csv` (see `data/README.md` for column mapping). Dataset replay in the Fraud Detector steps through these real rows in elapsed-time order — no transactions are invented.

## Limitations — read before quoting

- **2013, Europe, two days.** Fraud patterns, amounts and behaviour have changed; do not generalise rates to today's India/UPI context.
- **PCA-anonymised.** V1–V28 have no disclosed meaning; there is no customer, device, location, merchant or beneficiary information, so those AEGIS factors cannot be computed for this dataset.
- **Elapsed time only.** Exact clock times/timezone are unknown; “hour” is elapsed-time hour.
- **Labels are the dataset's**, taken as ground truth for evaluation; label noise cannot be assessed from the file.
- **Not connected to any real bank.** AEGIS analyses this published anonymised dataset and data you import locally; it must not be used for decisions about real people or payments.
- Duplicates (1,081 exact rows) were kept to match the published file and its SHA-256.

## Reproduce it

1. Download `creditcard.csv` from the TensorFlow mirror above (or Kaggle) and verify the SHA-256.
2. Load all rows; compute counts, amount quantiles by `Class`, amount-band and elapsed-hour (`Time mod 86400`) fraud rates, and per-feature AUC via the rank (Mann–Whitney) formula.
3. Apply the scoring table above to every row and compare `score ≥ 40` / `score ≥ 70` against `Class`.
4. Sample: all `Class=1` rows + 3,508 `Class=0` rows sampled with seed 42, sorted by `Time`.

*Attribution: Machine Learning Group – ULB / Worldline credit-card fraud dataset (DbCL-1.0). Report generated by AEGIS from the verified file; analysis code path: pandas + independent `csv` cross-check.*
