## A schedule's next fire times can be read

The new read `scheduler/next_fires` (capability `ryeos.execute.service.scheduler/next_fires`, in the scheduling bundle, judged at the owner of the schedule like the other scheduler reads) takes a `schedule_id` and a `count` and returns that many upcoming fire times, each strictly after the one before, computed by the same planner that gives `next_fire_at` in `scheduler/explain`. The answer is shorter than `count` where the schedule ends: at its `max_fires` or `expires_at`, after a one-shot has fired, or empty while the schedule is paused. A `count` above the service item's `limits.max_count` (shipped as 50) is refused as `next_fires_count_over_limit`, naming the count and the limit.

Detector: none: a new read; no stored record changes
Operator steps:
- Grant `ryeos.execute.service.scheduler/next_fires` to any key that should read it, at the scope its other scheduler reads have; a grant that holds every capability holds it already. To change the bound, edit `limits.max_count` in the service item and sign it; it takes effect at the next start.
