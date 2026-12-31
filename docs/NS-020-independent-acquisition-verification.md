# Independent acquisition verification
Run `python3 tools/verify_acquisition.py archive.zip` on a trusted workstation. Run tests with `python3 -m unittest discover -s tools -p test_verify_acquisition.py`. No extraction is performed. The default evidence limit is 128 GiB; metadata is limited to 1 MiB. The unsigned manifest establishes internal consistency only, not provenance. Preserve a separately trusted archive hash and custody record.

The build now runs the acquisition verifier tests before Android unit tests. Optionally pass `--trusted-sha256 HEX` to compare the evidence digest against an independently preserved value. This is the evidence digest, not the ZIP digest.
