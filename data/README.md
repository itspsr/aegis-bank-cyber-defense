# AEGIS data — ULB credit-card sample

`ulb-creditcard-sample.csv` is the enriched sample embedded in the AEGIS app, published here so you can inspect or re-import it.

## Source & licence

- **Dataset:** Credit Card Fraud Detection — Machine Learning Group, Université Libre de Bruxelles (ULB), with Worldline. 284,807 anonymised European card transactions over two days in September 2013; 492 labelled fraud (0.173%).
- **Listing:** https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud
- **Licence:** DbCL-1.0 (Database Contents License), per the Kaggle listing. Attribution: Machine Learning Group – ULB / Worldline.
- **Full file used:** `creditcard.csv` from https://storage.googleapis.com/download.tensorflow.org/data/creditcard.csv
- **SHA-256 (verified):** `76274b691b16a6c49d3f159c883398e03ccd6d1ee12d9d8ee38f4b4b98551a89`
- The raw 150 MB full file is **not** committed to this repository. Download it from the source above and verify the hash. Full-dataset analysis: [`../REPORT.md`](../REPORT.md).

## Sampling (enrichment disclosed)

- **All 492 fraud rows** + **3,508 legitimate rows** drawn with a fixed seed (Python `random_state=42`), sorted by elapsed time.
- **4,000 rows total, 12.3% fraud — versus 0.173% in the full data.** The sample is deliberately fraud-enriched so the app is useful to explore; **never quote 12.3% as the real fraud rate.**

## Column mapping

| Sample column | Meaning | Original dataset |
|---|---|---|
| `timestamp` | Ordering timestamp derived from elapsed seconds on an arbitrary 2013-09-01 base — the exact clock start is unpublished, so treat this as elapsed time, not a real clock time | `Time` |
| `customer` | `Anonymised EU cardholder` for every row — the dataset has no customer identities | — (not in dataset) |
| `amount` | Transaction amount in **euros (€)** | `Amount` |
| `channel` | `Card` for every row | — (card dataset) |
| `device` | `Not in dataset` | — (PCA-anonymised) |
| `location` | `Not in dataset (Europe)` | — (PCA-anonymised) |
| `beneficiary` | `Not in dataset` | — (PCA-anonymised) |
| `label` | `Fraud` / `Legit` ground-truth label | `Class` (1/0) |
| `elapsed_seconds` | Seconds since the first transaction in the full dataset | `Time` |
| `day` | Elapsed day 1 or 2 | derived from `Time` |
| `v14` | Strongest anonymised PCA feature (kept for the explainable scoring rule; real-world meaning undisclosed) | `V14` |
| `currency` | `EUR` | — |

V1–V13 and V15–V28 are not included in the sample; they remain in the full source file. Nothing in this sample identifies any person, account, device or merchant.

## Re-importing

In AEGIS → Fraud Detector → *Import your transactions*, choose this CSV. Rows with `label`/`v14`/`elapsed_seconds` are recognised as ULB-format and scored by the dataset engine, with the dataset label shown next to the engine verdict.
