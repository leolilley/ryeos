## `ryeos help` and `ryeos commands` are command items, and help names an unreadable package

`ryeos help` (with its `--plain` and `--all` flags) and `ryeos commands` are now command items of the core bundle, listed with the other lifecycle verbs, and run the same screens as before. When the installed package beside the binary cannot be read (its directory is unreadable, or no publisher trust file in it can be read), help and the other screens say so, naming the package's path and the fault, and say to reinstall the release so its package sits beside the binary; before, help silently listed only the built-in commands. A package verb run against such a package is refused `package_not_found` naming the same fault.

Detector: none: help answers the same words before and after, and a package that cannot be read now says why.
Operator steps:
- None. If help reports that the installed package cannot be read, reinstall the release.
