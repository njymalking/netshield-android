# Regression gates
Reject GPT metadata overlapping usable sectors, invalid occupied partition bounds, short/long/stalled acquisition streams, and existing destination overwrite. Verify exact readback byte count and SHA-256. These checks do not establish source immutability or implement ADB transport. Keep all existing CI gates enabled.
