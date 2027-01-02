## A run waiting on a question shows in the attention queue

A run parked on a question (`ask_user`) is listed in the attention queue as a "Question for you" item for the identity that launched it, with the prompt, the answer options, the thread that asked and the two digests an answer must name (`threads/answer` takes them). The item stays until the answer is recorded and offers `open` and `answer`; it cannot be acknowledged away. The signed attention config gained a source, `input_requested`, that reads the parked-run index.

Detector: the attention queue returns items of kind `input_requested` while a run waits for an answer
Operator steps:
- A node that carries its own copy of the attention config (`config:ryeos/ui/attention`) adds the `input_requested` source (query `inputs_pending`) to see these items.
