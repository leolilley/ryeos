## A bundle's commands register only when an install admitted them

Installing a bundle now writes a node-signed admission record for it, as a logged act of the identity that installed it, and lists each command item the bundle carries by the digest of its exact signed bytes. A node registers a bundle's command item only when its record lists that digest, so a command file placed by hand or swapped after the install is not registered. A command item with no record is set aside on its own: its bundle's other items load, the node starts, and `ryeos doctor` (`bundle_commands`) names each one with the code `bundle_command_not_admitted`. A bundle the node policy's command-registration section does not name still cannot install a command: that now shows as the same per-item refusal instead of failing the whole configuration load.

Detector: `bundle_command_not_admitted` in `ryeos doctor` (`bundle_commands`) and in the node's log at start
Operator steps:
- Run the upgrade's `ryeos init` step as the node's first holder: it admits the commands of every bundle it installs.
- Re-install a bundle you added yourself with `ryeos bundle install`, or re-admit it, as an identity that holds the install capability.
