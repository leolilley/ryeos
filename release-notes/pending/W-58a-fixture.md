## A refused handler scope check names the scopes that differ

When a handler's callback context does not carry the scopes sealed for its execution, the refusal `handler scopes differ from sealed execution scopes` now lists the entries only the handler holds and the entries only the sealed set holds. The refusal itself is unchanged; no stored record changes.

Detector: none: only the text of an existing refusal grows
Operator steps:
- Nothing to do.
