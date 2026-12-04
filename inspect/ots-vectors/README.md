# OpenTimestamps test vectors

`*.ots`, `invalid/*.ots` and the files they stamp (`hello-world.txt`, `bad-stamp.txt`,
`incomplete.txt`, `empty`) are the example proofs from the reference client,
[opentimestamps-client](https://github.com/opentimestamps/opentimestamps-client)
`examples/` (LGPL-3.0), copied unchanged as test data.

`incomplete.txt.upgraded.ots` is `incomplete.txt.ots` after `UPGRADE` asked
alice.btc.calendar.opentimestamps.org on 2026-12-04: it gained a Bitcoin attestation at
block 428648.

`*.info` is what python-opentimestamps 0.5.0 prints for each proof (`ots info`, verbosity
0), generated with the library's own `str_tree`; inspect/ots-test.lisp checks INFO
against it line for line, and checks that every proof is written back byte for byte.

`headers.txt` holds the mainnet headers the Bitcoin attestations name.
