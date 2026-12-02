# Mailpath

<p align="center"><img src="assets/banner.svg" alt="Mailpath animated banner" width="100%"></p>

**Trace the visible route recorded in an email's headers.** Mailpath extracts Received hops, header dates and Authentication-Results from a local RFC 5322 message.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB) ![Dependencies](https://img.shields.io/badge/Dependencies-Standard%20Library-16A34A) ![License](https://img.shields.io/badge/License-MIT-8B5CF6)

## What it solves

Raw mail headers are useful when diagnosing delivery delays or authentication failures, but long Received fields are hard to scan. Mailpath turns the route and the SPF/DKIM/DMARC results already present in the message into a compact local report.

## Features

- Reads an exported `.eml` file or header-only text.
- Lists Received hops in their stored order.
- Extracts the `from` and `by` host labels and parses hop dates.
- Summarizes SPF, DKIM and DMARC results from Authentication-Results.
- Flags a possible Received timestamp ordering anomaly.
- Never performs DNS lookups or sends mail.

## Run

Python 3.10+; no installation required.

```bash
python3 main.py message.eml
python3 main.py message.eml --json
python3 main.py message.eml --strict
```

## Example

```text
Subject: Build notification
Received hops: 2
  1. relay.example -> mx.example (2026-12-02T09:20:00+00:00)
  2. sender.example -> relay.example (2026-12-02T09:19:57+00:00)
Authentication: {'spf': ['pass'], 'dkim': ['pass'], 'dmarc': ['pass']}
```

Results are based only on headers supplied in the file. A header report is not proof that a sender or message is trustworthy; Received fields can be forged before they reach a trusted mail server.

## Layout and tests

- `main.py` — parser and CLI
- `tests/test_main.py` — unit tests
- `assets/banner.svg` — animated README banner

```bash
python3 -m unittest discover -s tests -v
```

## Contributing

Please include sanitized header fixtures and avoid committing real addresses, message IDs or private mail content.

## License

MIT. See [LICENSE](LICENSE).
