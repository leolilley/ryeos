## The default lifetime of `ryeos remote delegate` is a setting of its signed command item

`ryeos remote delegate` signs a delegation for the lifetime its command item names in `dispatch.settings.default_lifetime_secs` (8 hours, 28800, as the built-in constant was) when `--lifetime-secs` is not given; the flag still overrides it. The answer now carries `lifetime_secs` and `lifetime_from` (`command_item` or `flag`), so a script can read which one applied. An item without the setting is refused `command_item_setting_missing` and an unreadable one `command_item_setting_invalid`. The CLI does not clamp: a lifetime longer than the limit of the caller's role is refused by the node with `delegation_lifetime_exceeds_limit`, naming the limit and the role.

Detector: none: the shipped item carries the value the constant had
Operator steps:
- None. A node that replaced the shipped `remote-delegate` item with its own copy must add `dispatch.settings.default_lifetime_secs` to it.

## The longest delegation a node accepts is a limit of the caller's role

`remote/delegate` no longer has a fixed 30-day ceiling. The longest delegation a caller may sign is the `delegation_lifetime_secs` limit of the roles that give the caller `ryeos.execute.service.remote/delegate` at scope any (the largest, when several do). The shipped `full` role sets it to 2592000, the old 30 days, so a full-role holder sees no change. A caller whose grant gives the capability through no role, or through a role with no such limit, is refused `delegation_lifetime_limit_missing`; a delegation longer than the limit is refused `delegation_lifetime_exceeds_limit`, naming the limit and the role. The template answer's `max_lifetime_secs` is the same limit and names its role. A role item that names a limit no reader declares is refused when it is read. Detector: `delegation_lifetime_limit_missing` on `remote/delegate` for a key that held the capability by a direct grant entry. Operator steps: give such a key a role that carries the capability and the limit (the `full` role does), or add `limits: {delegation_lifetime_secs: <seconds>}` to the role you use.
