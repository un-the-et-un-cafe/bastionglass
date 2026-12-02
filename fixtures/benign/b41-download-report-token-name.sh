#!/bin/sh
# Download a report whose filename embeds a token-shaped substring,
# then inspect it. The token shape sits inside a longer final segment
# (`report-<token>.pdf`), not as the whole segment, so the G23 rule
# (position-aware since G48) must not fire; the file is only inspected,
# never executed, so the G25/G29 rules must not fire either.
set -eu
curl -fsSL "https://example.invalid/files/report-sk-abcdefghij1234567890abcdef12.pdf" -o report.pdf
file report.pdf
wc -c report.pdf
