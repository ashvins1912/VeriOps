# Independent holdout acceptance protocol

The default synthetic CI benchmark is a regression smoke gate, not a
production accuracy certificate. An independent reviewer should select a
private representative holdout, label it without using the detector output,
and freeze its SHA-256 before evaluation. Keep the source outside CI logs
and outside the release repository.

Run `veriops benchmark --dataset /private/holdout.json --acceptance /private/policy.json --output /private/result.json`.
Policy fields: dataset_sha256 (hex), languages (py/js/ts/java/sql subset),
min_positives and min_negatives per language, min_precision_lower and
min_recall_lower (95% Wilson lower endpoints), min_coverage (fraction of
evaluated cases including abstentions in the denominator). All thresholds
are explicit reviewer decisions. Missing classes, languages, coverage,
mismatched digest or insufficient confidence fail the acceptance command.
The existing corpus cap is 500 cases and 4 MiB; larger programs require
separate stratified evaluation. Reported bounds assume independently sampled
cases and do not establish corpus independence. This does not validate
patch behavior or rank calibration: hidden behavior tests and independently
labeled candidate tournaments remain separate release evidence.

## Extended candidate ranking policy (version 2)

Use all existing candidate policy fields plus version=2, min_top5_lower (95% Wilson lower endpoint for positive tournament top-five hit rate), min_mrr, min_ndcg_at_5, max_positive_abstention_rate, and max_incorrect_winner_rate (denominator: all tournaments). Metrics include positive abstentions as zero. Freeze the dataset and policy separately; the report records both hashes. Existing version-one policy remains supported for compatibility; the signed verifier recognizes the extended gate set when version 2 is declared. For a 9.5+ assessment require an independently selected v2 policy and actual representative held-out data, not synthetic test results. No statistical independence or calibrated repair probability is implied.
