## A bundle's commands register only when an install admitted them, and the installer's own grant pays for them

Installing a bundle now writes a node-signed admission record for it, as a logged act of the identity that installed it, and lists each command item the bundle carries by the digest of its exact signed bytes. A node registers a bundle's command item only when its record lists that digest, so a command file placed by hand or swapped after the install is not registered. A command item with no record is set aside on its own: its bundle's other items load, the node starts, and `ryeos doctor` (`bundle_commands`) names each one with the code `bundle_command_not_admitted`.

The install judges the installer, not the bundle's name. Each command's claims need the capabilities the node policy's `claim_rules` name, and the install checks that the installer's grant holds each of them at scope any, through the one check every other act uses. A bundle with no command installs for anyone who may install; a bundle with a command is refused with `bundle_command_capability_missing`, naming the capability and the command item, when the installer lacks one. The command-registration policy section no longer carries a per-bundle capability list, and the sixteen shipped init profiles no longer list one, so the section moves to schema 2: `ryeos start` on a node whose stored generation holds it at schema 1 refuses with the typed stale-schema text, which names `ryeos node reset policy-generation --node-profile <profile> --host-class <host-class> --reset-section command_registration --confirm` and then `ryeos init`, because no installed bundle's commands register until an init admits them. `ryeos node upgrade` plans both in one init (`--replace-node-policy-generation`). A later revoke of the installer's grant does not unload commands already admitted. `ryeos init` admits the installed bundles as the node's first holder, judged by that holder's grant; a bundle one of whose commands needs a capability that grant lacks is refused before its copy, with `bundle_command_capability_missing` naming the capability and the command item, and init fails. `ryeos help <command>` and a command typed on the command line name a set-aside command, its bundle and the repair, instead of reporting that no such command exists.

Detector: `bundle_command_not_admitted` in `ryeos doctor` (`bundle_commands`) and in the node's log at start; `bundle_command_capability_missing` from an install or an init
Operator steps:
- Run the upgrade's `ryeos init` step before `ryeos start`. Both documented paths run it: `ryeos node upgrade` plans an init whenever an installed bundle's commands have no current admission record, even when the installed bundles are identical to the new tree, and the manual procedure's re-initialise step is that init. It admits the commands of every installed bundle the node's first holder may install, and it replaces a policy generation that still carried the per-bundle capability list. A node started without it still starts; every command of the installed bundles is then set aside. Once set aside, a node's commands come back when `ryeos init` runs again, and another bundle's commands also with `ryeos bundle install` for the bundle as an identity whose grant holds what they need.
- A node whose first `ryeos init` supplied its own operator key (`--operator-key`) keeps that key off its volume, and `ryeos node upgrade` cannot carry it: its init step is refused with `operator_key_required` before anything is written. On such a node run `ryeos init --operator-key <path> --operator-custody <file|hardware_store>` by hand with the other arguments the plan lists; it restores the commands and writes no second genesis entry.
- A node where an earlier `ryeos init` run without `--operator-key` made a key file on the volume that is not the one the node's operator genesis names is refused by every init with `operator_key_stray_on_volume`, naming the file and both fingerprints. Check that the file's fingerprint is not the genesis's, remove that file, then run init with the operator key.
- A bundle whose commands the first holder's grant does not cover is refused by `ryeos init`: give the identity that installs it the capability named in the finding, then run `ryeos init` again.
- If the only identity with a grant on the node loses its grant file, no step in ryeos restores it today: `ryeos init` refuses a node whose authority log lists a grant that is no longer on disk, and the bundle's commands stay set aside. Keep a copy of the node's grant files.

## `ryeos init` installs and replaces a bundle through the one install function

Init no longer carries its own copy of the install steps. Four things change for init, and nothing else does:
- A source that overlaps the bundle's target or its staging path is refused; before, init copied a tree into itself.
- A staging path that is a symlink or not a directory is refused; before, init removed whatever stood there.
- A staging copy that fails verification is removed at once; before, it stayed until the next run.
- Source file modification times are not kept on the installed copy, as for every other install; nothing reads them.
Detector: none: init's installed tree and registration are the same bytes.
Operator steps: none.

## `ryeos init` judges each bundle before it is copied, and a key without the install capabilities is refused

Init judges every bundle's commands against the first holder's grant before the bundle is copied, and admits them once it is in place, instead of scanning the installed bundles at the end. On a node's first run the bundles that provide the roles genesis and the caller-role policy name install first, unjudged, because genesis writes the grant they are judged by; the others are judged by that grant. Three things change:
- A run over an initialized node whose first holder's key lacks a capability a bundle's command needs is refused before anything is copied, with `bundle_command_capability_missing` naming the capability and the command item; before, init copied the bundle and reported it unadmitted.
- `ryeos init` no longer reports `bundles_not_admitted`, on the console or in `--json`; a bundle it cannot admit fails the run.
- A run over an initialized node whose authority log holds no entry is refused with `authority_log_missing`; before, its bundles stayed unadmitted.
Detector: `bundle_command_capability_missing` or `authority_log_missing` from `ryeos init`.
Operator steps:
- Run `ryeos init` with a key that holds the install capabilities the finding names; the node's first holder's key does.
- For `authority_log_missing`, set the node up again from a fresh app root.
