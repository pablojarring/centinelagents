# Security

Centinel reads code that may be hostile and can connect to servers, so a flaw in it matters. Examples: analyzed code that gets executed without `--test-cmd`, a secret that reaches a model or a report, or a command on a server outside the list of `centinel access`.

Please do not publish the details in an issue. Use **Report a vulnerability** in the [Security tab](https://github.com/pablojarring/centinelagents/security). If that button is not there, open an issue that only asks for a private contact.

Only the latest version on `main` gets fixes.
