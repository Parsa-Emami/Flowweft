#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
exec node "$(dirname "$0")/package-source.mjs" "$@"
