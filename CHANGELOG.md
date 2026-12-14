# Changelog

## Release 1.3.0 (2026-12-14)

Improved resilience to transient network errors: HTTP requests to GitHub now
use a shared session that retries dropped connections, timeouts, 429 and 5xx
responses with exponential backoff. Requests have connect/read timeouts, Gist
files that cannot be fetched are skipped, and unexpected errors during a run
no longer stop the main loop.

Python 3.10 is no longer supported. GistSight now requires Python >= 3.11.

Updated dependencies.


## Release 1.2.0 (2026-05-05)

The content (file_info["raw_url"]) and description of Gists is now set as the content of the
sightings.

Updated dependencies.


## Release 1.1.0 (2025-02-13)

Improved monitoring.


## Release 1.0.0 (2025-02-13)

This release introduces the capability to report errors, warnings,
and heartbeats to a Valkey datastore, facilitating centralized monitoring.


## Release 0.2.0 (2025-01-09)

It is now possible to specify the maximum number of sightings to create for a single Gist.


## Release 0.1.0 (2025-01-09)

First working prototype published on Pypi.org