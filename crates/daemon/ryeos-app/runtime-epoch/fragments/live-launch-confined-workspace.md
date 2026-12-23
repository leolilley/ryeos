---
row: IH-77a
summary: a launch's resume context records the workspace a fixed route confined its live root to
---
The launch metadata's resume context gains `confined_workspace`, the workspace a
fixed route confined the launch to (null for a launch admitted by a
registration). Resume re-admits the live root through the confined walk below
that workspace when it is set. A run stored before this change has no such
field and is not decoded.
