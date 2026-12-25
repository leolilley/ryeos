## `ryeos node operator rotate` records the new operator's grant in the authority log

A rotation moves the operator's grant to the new key. The move is now one logged act that retires the old key's grant file and issues the new key's, so a signed request made with the new key can name where the log holds its grant. A node whose authority log has no head yet takes the log's window from its policy, and refuses with `authority_log_window_unknown` and the policy's load error when there is none.

Detector: `authority_log_window_unknown` from `ryeos node operator rotate`
Operator steps:
- None.
