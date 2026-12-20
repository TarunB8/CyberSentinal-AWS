# Synthetic winter fixtures

These files use reserved documentation IP ranges and are safe for demos. They intentionally contain normal winter shopping traffic, authentication bursts, a successful login after failures, IPv6 evidence, administrative activity, web errors, injection/traversal test indicators and a malformed timestamp.

Expected high-level findings:

- `FW-AUTH-001` authentication failure burst.
- `FW-AUTH-003` failure followed by success.
- `FW-WEB-001` administrative endpoint access.
- `FW-WEB-003` bounded injection/traversal indicator.
- `FW-WEB-004` suspicious automated user agent.
- `FW-WEB-002` web error burst when enough matching records fall into one window.
