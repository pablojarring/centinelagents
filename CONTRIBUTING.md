# Contributing

```bash
git clone https://github.com/pablojarring/centinelagents
cd centinelagents
pip install -e ".[dev]"
pytest -q        # does not use the network
```

The most useful things you can send:

- **A false alarm.** Open an issue with the rule and the smallest piece of code that triggers it.
- **Something it missed.** The same, with a link to the published advisory if there is one.
- **A rule.** Add a test that fails without it and one with similar code that is safe.

A change is easier to accept if it keeps these promises: a finding quotes a line that exists, a patch is checked again before it is shown, what was not reviewed is declared, and nothing ever says that a system is secure.

Do not paste secrets or code that is not yours to share.
