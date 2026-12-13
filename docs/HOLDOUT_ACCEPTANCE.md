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
