# Archive and image boundaries
Archive members must resolve to their expected canonical paths; metadata is limited to 1 MiB. This is not a defense against concurrent privileged filesystem changes. Image geometry outside supported byte ranges is reported rather than aborting the entire partition mapping. No ADB transport is added.
