#!/bin/sh
# wget fetch with an Authorization header from a variable, saved under the
# remote name and only inspected — no literal token, no execution, so
# neither the header-or-URL rule (G23) nor the remote-name rule (G29) fires.
set -eu
wget -q --header="Authorization: Bearer $TOKEN" https://example.invalid/report.csv
head -n 5 report.csv
