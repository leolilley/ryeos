## A paused schedule is dormant: resume is judged against the grant as it stands

The shipped scheduler knowledge now states what a paused schedule is: it keeps its record and history, holds no running authority and fires nothing; `scheduler.resume` and `scheduler.reauthorize` are judged against the owner's grant as it stands when called (409 `schedule_authority_invalid` and `schedule_reauthorize_not_covered` when it no longer covers what the schedule declares); and a schedule whose own lifetime ran out is not renewed by `ryeos renew-key` (409 `schedule_lifetime_exhausted` on resume). This describes behaviour that is already in place; nothing changes in the node.

Detector: none: documentation of existing behaviour
Operator steps:
- None.
