# Test fixtures

The CycloneDX 1.6 JSON schemas that `test_pqc_cbom.py` validates the agent's CBOM against. They are
unmodified copies from the CycloneDX specification repository, tag `1.6.1`
(https://github.com/CycloneDX/specification/tree/1.6.1/schema), licensed Apache-2.0 by the CycloneDX
project (OWASP Foundation).

| File | SHA-256 |
| --- | --- |
| `bom-1.6.schema.json` | `efc54d749e32a6e16abd19394b80b4c67d846e12c782e04505130375f94ea541` |
| `spdx.schema.json` | `c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6` |
| `jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

Full validation also needs the `jsonschema` package (`python3 -m pip install jsonschema`). Without it,
that one test is skipped and the stdlib rule checks in the same file still run.

`incident_store_1_18_3.py.txt` is the investigations store as released in Scouter 1.18.3 (commit `a8b4fb0`), unchanged.
`test_memory.py` runs it as the older version a user goes back to, to check that its edits come back after the next
upgrade. A test compares it with the release whenever the git history is there.
