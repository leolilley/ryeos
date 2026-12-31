# Host adapters

Production executables installed by an external host administrator live here.
They adapt host-owned lifecycle or isolation facilities into protected ryeos
runtime inputs. They are not ryeos Tool binaries and are not launched as
Tools by the ryeos execution engine.

Host adapters may compose Lillux kernel APIs with narrow ryeos binding formats,
but ryeos must not use them to acquire or manage external host authority.
