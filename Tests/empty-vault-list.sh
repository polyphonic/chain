#!/bin/sh
# File-only tests must not discover the signed CLI's Apple vaults.
[ "$#" -eq 2 ] && [ "$1" = vault ] && [ "$2" = list ] || exit 3
printf '[]\n'
