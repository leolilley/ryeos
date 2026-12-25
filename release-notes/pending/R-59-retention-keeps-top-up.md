## The authority log's retention keeps a topped-up grant

The log's retention kept the newest entry of a grant only when the grant came from genesis or an issue. A grant a first holder's top-up replaced was therefore lost once its entry aged out, and a signed request or completion naming that grant could no longer find its position. A top-up now counts as issuing a grant, so its newest entry survives trimming.

Detector: a grant's position not found in the authority log after a trim
Operator steps:
- None.
