# Contributing to aydlette-vdr-aws-tap

This is the AWS adapter for [aydlette-vdr-tap](https://github.com/sam-aydlette/aydlette-vdr-tap), the vulnerability-evidence method's TAP plugin.
[`specs/spec-aydlette-vdr-aws-v0.md`](specs/spec-aydlette-vdr-aws-v0.md) specifies what the adapter does. The method, and
the paper requirements the adapter serves, are in the core repository's spec.

## Definition of done

The definition of done is the core repository's (its `CONTRIBUTING.md`): a change, a release and the method each have
their own level. The adapter adds the following.

### A change is done when

Everything in the core's list holds, and:

- [ ] **Both test suites pass.** Run the core's tests too: the adapter imports the core's reconciliation loader, and the
      core's coverage Search reads what the adapter writes.
- [ ] **A rule never guesses.** A new inside-out rule names the facts it read (`method`, `evidence`). When it cannot
      answer, it emits nothing, so the gap shows as G7.
- [ ] **A probe failure is never "no path".** An outside-in verdict reads as no path only from an answer that proves
      it, such as S3's `AccessDenied`. A timeout or other error leaves the component unanswered.
- [ ] **New tags are documented.** A new or changed tag is in `tags.py`'s table, the README's tag table and the spec.
- [ ] **It ran against a real account,** through aws_core's sweep in a TAP session, and you read the declarations,
      observations and `aydlette-aws-coverage`.

### A release is done when

Everything in the core's list holds, and:

- [ ] **The core is pinned by commit.** `boot/ci.boot.json` installs `aydlette_vdr` from its repository at a pinned
      commit, not from `_dev-plugins`. `validate_plugin --repo --strict` fails until it does.
- [ ] **The core's links are absolute.** Links to the core repository use its published URL.

## Probing is outbound traffic

The `outside_in` collector connects to every internet endpoint aws_core lists, with one TLS handshake and one `GET`
each. Run it only against systems you own or are authorized to test. Set `AYDLETTE_VDR_PROBE_ALLOWLISTED=true` only
when the probe's source address really is on the target's allowlist (REQ-IRV-11).

## Working on the spec

Same as the core: change the criterion first, cite it from the test that proves it
(`@pytest.mark.spec("req-aydlette-vdr-aws-<area>-<n>")`), and set it `Implemented` in the same change.
`tests/test_spec.py` fails when the spec and the tests disagree.

## Running the checks

Inside a TAP session's web container, with both plugins under `_dev-plugins/`:

```bash
.venv/bin/pytest -q -p no:cacheprovider --strict-markers _dev-plugins/aydlette_vdr/tap_plugin _dev-plugins/aydlette_vdr_aws/tap_plugin
(cd _dev-plugins/aydlette_vdr_aws && /app/.venv/bin/ruff format --no-cache --check .)
.venv/bin/python manage.py validate_plugin _dev-plugins/aydlette_vdr_aws/tap_plugin/aydlette_vdr_aws --level loads --strict
.venv/bin/python manage.py validate_plugin _dev-plugins/aydlette_vdr_aws --repo --strict
.venv/bin/python manage.py import_plugin_grift aydlette_vdr_aws --bundle searches
```

Use mypy as the core describes, with this plugin's modules. The pure modules (`tags.py`, `observe.py`, `build.py`,
`outside_in.py`, `coverage.py`) also test outside TAP:

```bash
uv run --no-project --python 3.14 --with pytest python -m pytest -q tap_plugin/aydlette_vdr_aws/tests/test_rules.py \
  tap_plugin/aydlette_vdr_aws/tests/test_build.py tap_plugin/aydlette_vdr_aws/tests/test_outside_in.py \
  tap_plugin/aydlette_vdr_aws/tests/test_spec.py
```

## Licensing

Code is Apache-2.0 (`LICENSE`) and documentation is CC BY 4.0 (`LICENSES/CC-BY-4.0.txt`). By contributing, you agree to
license your work under the same terms.
