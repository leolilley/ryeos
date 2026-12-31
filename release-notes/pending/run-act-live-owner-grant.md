## A running thread's acts are judged against its owner's grant as it stands

A thread that is already running is now judged against its owner's grant each time it acts through its callback: a tool or child dispatch, a follow child, a dedicated session's start, command or end, a vault read or write, a bundle event, a runtime-authored item, or a project snapshot. The judgement uses the key the thread acts for and the owner its chain records. That key's grant, read when the act is made, must still let the owner run the thread's item. Before, only the capabilities fixed when the thread launched were judged, so a grant withdrawn or narrowed mid-run did not reach work already going. Now such an act is refused with the one check's code, for example `launch_grant_missing` or `capability_missing`. Appending events, finishing, continuing and reading are not judged this way, so a refused run can still record how it ended. Whether a refused act fails its step or parks the run until the capability returns is the node policy's `authority_change.run_on_grant_narrowing` setting.

Detector: none: no stored record changes
Operator steps:
- None.
