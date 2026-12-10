# Radar fixtures

`radar_output.json` follows the JSON that Radar's controller writes for `-o <file>.json`
(`controller/helpers.py` → `save_json_output`, one entry per template with
`name`, `description`, `severity`, `certainty`, `locations`, `debug`), with Rust
locations formatted as `<file>:<line>:<start_col>-<end_col>` (`api/utils/dsl/dsl.py`
→ `extract_location`) and localized to the scanned path.

It is **constructed from that schema**, not captured from a live run: the test
environment has no Docker stack for Radar. Template names, severities and
certainties are copied from Radar's built-in templates
(`api/builtin_templates/*.yaml`, auditware/radar main, Dec 2026). Replace it with a
captured run (`radar -p examples/contracts/solana/vulnerable -o radar_output.json
--fail-on none`) when Radar is available.
