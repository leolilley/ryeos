## The default lifetime of `ryeos remote delegate` is a setting of its signed command item

`ryeos remote delegate` signs a delegation for the lifetime its command item names in `dispatch.settings.default_lifetime_secs` (8 hours, 28800, as the built-in constant was) when `--lifetime-secs` is not given; the flag still overrides it. The answer now carries `lifetime_secs` and `lifetime_from` (`command_item` or `flag`), so a script can read which one applied. An item without the setting is refused `command_item_setting_missing` and an unreadable one `command_item_setting_invalid`. The CLI does not clamp: a lifetime longer than the limit of the caller's role is refused by the node with `delegation_lifetime_exceeds_limit`, naming the limit and the role.

Detector: none: the shipped item carries the value the constant had
Operator steps:
- None. A node that replaced the shipped `remote-delegate` item with its own copy must add `dispatch.settings.default_lifetime_secs` to it.
