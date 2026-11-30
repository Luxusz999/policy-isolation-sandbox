# Policy Isolation Sandbox

A clean-room, synthetic demonstration of least-privilege authorization for small automated workflows. It uses exact-match allowlists, rejects wildcard grants, and denies requests without an explicit grant.

## What it demonstrates

- Explicit subject, action, and resource grants.
- Deny-by-default authorization decisions.
- Separation between read and write capabilities.
- No implicit permission transfer between identities.
- Input validation and automated negative tests.

## Quick start

Requirements: Python 3.10 or newer. No third-party packages are required.

```bash
python -m unittest discover -s tests -v
python policy_sandbox.py
```

The included policy and identities are synthetic examples. Replace them only in your own private test environment when experimenting.

## Security boundary and limitations

This project demonstrates an authorization decision pattern; it is **not** an operating-system sandbox, container boundary, identity provider, secrets manager, or production security framework. It does not isolate processes or enforce permissions on external resources. A real deployment must connect authorization decisions to independently enforced controls, authenticate subjects, protect policy changes, define revocation behavior, and test failure modes.

## License

MIT. See [LICENSE](LICENSE).