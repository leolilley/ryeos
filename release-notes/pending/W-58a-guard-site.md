## A refused start recheck names where the thread took the guard it holds

When a node refuses to start the external runtime qualification check because the calling thread already holds a CAS mutation guard or a fork-sensitive descriptor lease, the refusal now ends with where each was taken (`file:line:column`), so the thread that holds it can be found. The checks themselves are unchanged: the same threads are refused and the same threads pass.

Detector: none: only the text of a refusal grew
Operator steps: none
