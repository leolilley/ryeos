## A refused start recheck names where the thread took the guard it holds

The external runtime qualification check refuses to start when the calling thread already holds a CAS mutation guard or a fork-sensitive descriptor lease. That refusal now ends with where each one was taken (`file:line:column`), so the code that holds it can be found. The checks themselves are unchanged: the same threads are refused and the same threads pass.

Detector: none: only the text of a refusal grew
Operator steps: none
