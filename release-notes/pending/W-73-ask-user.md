## A directive can ask a person a question and wait for the answer

A directive run that holds the capability `ryeos.execute.tool.ryeos/core/ask_user` is offered a built-in tool, `ask_user`, that takes a prompt and a closed set of options. The run stops before the tool's result, waits (across a daemon restart) and, when a holder of `ryeos.act.thread.answer` answers through `threads/answer`, resumes with the chosen option as the tool's result; the model is not sampled again for the ask. A run without the capability is not offered the tool, and the daemon refuses a call it makes anyway with no request written and nothing parked. The new callback method is `runtime.request_input`; under a thread ceiling it is refused, like other methods that park or act for a run. A directive's declared capabilities of `ryeos.execute.tool.*` now include this tool.

Detector: a directive run whose capabilities match `ryeos.execute.tool.*` is offered a tool named `ask_user`; a declared tool item with that name is refused at launch as reserved
Operator steps:
- If a tool item of yours is named `ask_user`, rename it before updating.
- To keep a broad-tool directive from asking, narrow its declared capabilities so they do not match `ryeos.execute.tool.ryeos/core/ask_user`.
