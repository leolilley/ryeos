## The ordinary content manifest limit is node policy

The size of an ordinary-content manifest is now held to the node policy's `external_content.content_tier.max_manifest_bytes`, which the shipped profiles set to 1 MiB, the limit that was fixed in code. Where ordinary content first arrives (an import, a launch's content, a retained result, a workspace output captured as ordinary content), a manifest whose canonical bytes are over the figure is refused, naming `content_tier.max_manifest_bytes`. A manifest already stored still reads, judged only against the large-content format's own bound. A workspace-output capture root now also carries a required `effective_manifest_bytes`, sealed at launch. The capture and its later changes are judged against that figure, not against the policy in force when they run. A launch or capture record written by an earlier build is refused at load, and the work is re-run.

Detector: a capture refused naming `content_tier.max_manifest_bytes`; a stored workspace-output capture root refused at load for a missing `effective_manifest_bytes`
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the shipped profiles carry the figure. A node whose owner edited `content_tier` keeps the figure it set.
