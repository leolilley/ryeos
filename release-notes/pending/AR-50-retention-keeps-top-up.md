## The authority log's retention keeps a topped-up grant

The log's retention kept the newest entry of a grant only when the entry's kind was on a short list. A grant a first holder's top-up replaced was therefore lost once its entry aged out, and a bundle-set update by that holder could no longer record its grant's position. An entry that puts or removes a file in the grants directory is now a grant entry whatever its kind, so the newest entry of every grant in force survives trimming.

Detector: a grant's position not found in the authority log after a trim
Operator steps:
- None.
